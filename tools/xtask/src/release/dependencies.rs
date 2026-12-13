//! Reviewed component identities matched to the output roles of an imported bundle.
use super::{Result, digest, hex_pin, read, text};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::{collections::BTreeMap, path::Path};

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Output {
    pub(super) action: String,
    pub(super) name: String,
    pub(super) artifact: String,
}

type Outputs = BTreeMap<String, Output>;

pub(super) fn verified_outputs(bundle: &Path, report: &Value) -> Result<Outputs> {
    let pin = text(report, "manifest")?;
    if !hex_pin(&pin) {
        return Err("invalid qualification manifest pin".into());
    }
    let store = tempfile::tempdir()?;
    let store_path = store.path().to_str().ok_or("store path must be UTF-8")?;
    let selection = [
        "--store",
        store_path,
        "--root",
        "evidence",
        "--manifest-sha256",
        &pin,
    ];
    let mut import = vec!["bundle", "import"];
    import.extend(selection);
    import.extend([
        "--file",
        bundle.to_str().ok_or("bundle path must be UTF-8")?,
    ]);
    crate::srx(&import)?;
    let mut inspect = vec!["bundle", "inspect"];
    inspect.extend(selection);
    let inspected = crate::srx(&inspect)?;
    parse_outputs(&inspected, report)
}

fn parse_outputs(inspected: &str, report: &Value) -> Result<Outputs> {
    let mut outputs = BTreeMap::new();
    for line in inspected.lines().filter(|line| line.starts_with("output ")) {
        let fields: Vec<_> = line.split_whitespace().collect();
        let ["output", role, action, name, artifact] = fields.as_slice() else {
            return Err("invalid inspected bundle output".into());
        };
        if !hex_pin(action)
            || !hex_pin(artifact)
            || outputs
                .insert(
                    (*role).to_owned(),
                    Output {
                        action: (*action).to_owned(),
                        name: (*name).to_owned(),
                        artifact: (*artifact).to_owned(),
                    },
                )
                .is_some()
        {
            return Err("invalid or duplicate inspected bundle output".into());
        }
    }
    let application = outputs
        .remove("application")
        .ok_or("missing verified application output")?;
    if report["action"] != application.action || report["artifact"] != application.artifact {
        return Err("application output differs from qualification report".into());
    }
    Ok(outputs)
}

// The package's exact source pin is reviewed separately. Shared recipe bytes
// matter here; the global lock, generated releases list and unrelated exports do not.
pub(super) fn recipe_scope(locked: &Value) -> Result<String> {
    recipe_scope_at(Path::new("."), locked)
}

fn recipe_scope_at(root: &Path, locked: &Value) -> Result<String> {
    let inputs = locked["inputs"]
        .as_object()
        .ok_or("missing locked recipe inputs")?;
    let source = text(&locked["package"], "source")?;
    let mut hash = Sha256::new();
    hash.update(b"srx-catalog-runtime-dependencies-v1\n");
    let mut count = 0;
    for (path, pin) in inputs {
        if path == &source || !(path.starts_with("recipes/") || path.starts_with("assets/")) {
            continue;
        }
        let pin = pin
            .as_str()
            .filter(|pin| hex_pin(pin))
            .ok_or("invalid recipe input pin")?;
        if !super::vex::safe_path(path) || digest(&root.join(path))? != pin {
            return Err(
                format!("runtime dependency recipe input differs from its lock: {path}").into(),
            );
        }
        hash.update(path.as_bytes());
        hash.update(b"\0");
        hash.update(pin);
        hash.update(b"\n");
        count += 1;
    }
    if count == 0 {
        return Err("runtime dependency policy requires locked recipe inputs".into());
    }
    Ok(format!("{:x}", hash.finalize()))
}

pub(super) fn declaration<'a>(policy: &'a Value, locked: &Value) -> Result<Option<&'a Value>> {
    if policy["schema"] != 1 {
        return Err("unsupported runtime dependency policy".into());
    }
    let package = &locked["package"];
    let mut matches = policy["profiles"]
        .as_array()
        .ok_or("missing runtime profiles")?
        .iter()
        .filter(|profile| {
            ["name", "variant", "system"]
                .into_iter()
                .all(|key| profile[key] == package[key])
                && profile["versions"]
                    .as_array()
                    .is_some_and(|items| items.contains(&package["version"]))
        });
    let profile = matches.next();
    if matches.next().is_some() {
        return Err("multiple matching runtime dependency profiles".into());
    }
    Ok(profile)
}

pub(super) fn scopes() -> Result {
    let lock = read(Path::new("Catalog.lock"))?;
    for locked in lock["versions"]
        .as_array()
        .ok_or("missing locked versions")?
    {
        let package = &locked["package"];
        println!(
            "{} {} {} {} {}",
            text(package, "name")?,
            text(package, "version")?,
            text(package, "variant")?,
            text(package, "system")?,
            recipe_scope(locked)?
        );
    }
    Ok(())
}

pub(super) fn missing_profiles(root: &Path, candidate: Option<(&str, &str)>) -> Result<Vec<Value>> {
    let lock = read(&root.join("Catalog.lock"))?;
    let policy = read(&root.join("security/runtime-dependencies.json"))?;
    inventory_gaps(root, &lock, &policy, candidate)
}

fn inventory_gaps(
    root: &Path,
    lock: &Value,
    policy: &Value,
    candidate: Option<(&str, &str)>,
) -> Result<Vec<Value>> {
    let mut missing = Vec::new();
    for locked in lock["versions"]
        .as_array()
        .ok_or("missing locked versions")?
    {
        let package = &locked["package"];
        let (name, version, variant, target) = (
            text(package, "name")?,
            text(package, "version")?,
            text(package, "variant")?,
            text(package, "system")?,
        );
        if candidate.is_some_and(|pair| pair != (name.as_str(), version.as_str())) {
            continue;
        }
        match declaration(policy, locked)? {
            Some(profile) => check_scope(root, locked, profile)?,
            None => {
                recipe_scope_at(root, locked)?;
                missing.push(
                    json!({"package":name,"version":version,"variant":variant,"target":target}),
                );
            }
        }
    }
    Ok(missing)
}

pub(super) struct Dependencies {
    pub(super) runtime: BTreeMap<String, (String, Output)>,
    pub(super) static_host: Vec<String>,
}

fn check_scope(root: &Path, locked: &Value, profile: &Value) -> Result {
    if profile["recipe_sha256"] != recipe_scope_at(root, locked)? {
        return Err(format!(
            "runtime dependency review does not match the locked recipe inputs for {}",
            text(locked, "identity")?
        )
        .into());
    }
    Ok(())
}

pub(super) fn resolve(policy: &Value, locked: &Value, outputs: Outputs) -> Result<Dependencies> {
    let profile = declaration(policy, locked)?.ok_or_else(|| {
        let package = &locked["package"];
        format!(
            "missing reviewed runtime dependencies for {}/{}/{}/{}",
            package["name"], package["version"], package["variant"], package["system"]
        )
    })?;
    check_scope(Path::new("."), locked, profile)?;
    match_outputs(profile, outputs)
}

fn runtime_roles(profile: &Value) -> Result<&serde_json::Map<String, Value>> {
    profile["runtime"]
        .as_object()
        .ok_or_else(|| "missing reviewed runtime output roles".into())
}

pub(super) fn component_identity(component: &str) -> Result<(&str, &str)> {
    component
        .split_once('@')
        .filter(|(name, version)| !name.is_empty() && !version.is_empty())
        .ok_or_else(|| "runtime output needs an exact catalog component".into())
}

pub(super) fn declared_components(profile: &Value) -> Result<std::collections::BTreeSet<&str>> {
    runtime_roles(profile)?
        .values()
        .map(|component| {
            let component = component
                .as_str()
                .ok_or("invalid reviewed runtime component")?;
            component_identity(component)?;
            Ok(component)
        })
        .collect()
}

fn match_outputs(profile: &Value, outputs: Outputs) -> Result<Dependencies> {
    let roles = runtime_roles(profile)?;
    if outputs.len() != roles.len() || !outputs.keys().all(|role| roles.contains_key(role)) {
        return Err("verified runtime output roles differ from the dependency review".into());
    }
    let mut runtime = BTreeMap::new();
    let mut by_artifact = BTreeMap::new();
    for (role, output) in outputs {
        let component = text(&profile["runtime"], &role)?;
        component_identity(&component)?;
        if by_artifact
            .insert(output.artifact.clone(), component.clone())
            .is_some_and(|other| other != component)
        {
            return Err("same runtime artifact has conflicting component identities".into());
        }
        runtime.insert(role, (component, output));
    }
    let mut static_host = Vec::new();
    for component in profile["static_host"]
        .as_array()
        .ok_or("missing reviewed static components")?
    {
        let component = component
            .as_str()
            .ok_or("invalid static component identity")?;
        if component != "musl-dev" || static_host.iter().any(|name| name == component) {
            return Err("unknown or duplicate static host component".into());
        }
        static_host.push(component.to_owned());
    }
    Ok(Dependencies {
        runtime,
        static_host,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_exact_profiles_are_distinct_from_invalid_reviews() {
        let root = tempfile::tempdir().unwrap();
        let recipe = "recipes/build.srx";
        std::fs::create_dir(root.path().join("recipes")).unwrap();
        std::fs::write(root.path().join(recipe), b"recipe").unwrap();
        let pin = digest(&root.path().join(recipe)).unwrap();
        let locked = |system| {
            json!({
                "identity":"fixture",
                "package":{"name":"nginx","version":"1.30.9","variant":"minimal","system":system,"source":"source"},
                "inputs":{recipe:&pin}
            })
        };
        let gnu = locked("linux-x86_64-gnu");
        let musl = locked("linux-x86_64-musl");
        let lock = json!({"versions":[gnu, musl]});
        let scope = recipe_scope_at(root.path(), &lock["versions"][0]).unwrap();
        let mut policy = json!({"schema":1,"profiles":[{
            "name":"nginx","versions":["1.30.9"],"variant":"minimal","system":"linux-x86_64-gnu",
            "recipe_sha256": scope
        }]});
        assert_eq!(
            inventory_gaps(root.path(), &lock, &policy, None).unwrap(),
            vec![
                json!({"package":"nginx","version":"1.30.9","variant":"minimal","target":"linux-x86_64-musl"})
            ],
        );
        policy["profiles"][0]["versions"] = json!(["1.30.8"]);
        assert_eq!(
            inventory_gaps(root.path(), &lock, &policy, None)
                .unwrap()
                .len(),
            2
        );
        policy["profiles"][0]["versions"] = json!(["1.30.9"]);
        policy["profiles"][0]["recipe_sha256"] = json!("wrong");
        assert!(inventory_gaps(root.path(), &lock, &policy, None).is_err());
    }

    #[test]
    fn static_review_does_not_invent_a_dynamic_dependency() {
        let static_binary = json!({"runtime":{},"static_host":[]});
        assert!(
            match_outputs(&static_binary, BTreeMap::new())
                .unwrap()
                .static_host
                .is_empty()
        );
        let missing = json!({"runtime":{"loader":"glibc@2.44"},"static_host":[]});
        assert!(match_outputs(&missing, BTreeMap::new()).is_err());
        let linked = json!({"runtime":{},"static_host":["musl-dev"]});
        assert_eq!(
            match_outputs(&linked, BTreeMap::new()).unwrap().static_host,
            ["musl-dev"]
        );
    }

    #[test]
    fn inspection_requires_a_bound_application_and_every_provider() {
        let action = "a".repeat(64);
        let artifact = "b".repeat(64);
        let text = format!(
            "output application {action} out {artifact}\noutput loader {action} out {artifact}\n"
        );
        assert!(parse_outputs(&text, &json!({"action":action,"artifact":"wrong"})).is_err());
        let outputs = parse_outputs(&text, &json!({"action":action,"artifact":artifact})).unwrap();
        let profile = json!({"runtime":{"loader":"glibc@2.44"},"static_host":[]});
        assert_eq!(
            match_outputs(&profile, outputs).unwrap().runtime["loader"].0,
            "glibc@2.44"
        );
        let conflicting = format!("{text}output library_0 {action} out {artifact}\n");
        let outputs =
            parse_outputs(&conflicting, &json!({"action":action,"artifact":artifact})).unwrap();
        let profile =
            json!({"runtime":{"loader":"glibc@2.44","library_0":"other@1"},"static_host":[]});
        assert!(match_outputs(&profile, outputs).is_err());
    }
}
