//! Prepare one signed candidate in a disposable checkout, without credentials to publish it.
use crate::{Result, release};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::{
    env,
    fmt::Write as _,
    fs,
    path::Path,
    process::{Command, Stdio},
};

fn output(command: &mut Command) -> Result<Vec<u8>> {
    let result = command.stderr(Stdio::inherit()).output()?;
    if !result.status.success() {
        return Err(format!("{command:?} failed: {}", result.status).into());
    }
    Ok(result.stdout)
}

fn line(command: &mut Command) -> Result<String> {
    Ok(String::from_utf8(output(command)?)?
        .trim_end_matches('\n')
        .to_owned())
}

fn git(root: &Path) -> Command {
    let mut command = Command::new("git");
    command.current_dir(root).env("LC_ALL", "C");
    command
}

fn hex(value: &str, len: usize, uppercase: bool) -> bool {
    value.len() == len
        && value.bytes().all(|b| {
            b.is_ascii_digit()
                || if uppercase {
                    (b'A'..=b'F').contains(&b)
                } else {
                    (b'a'..=b'f').contains(&b)
                }
        })
}

fn version_parts(version: &str) -> Option<Vec<u64>> {
    let parts = version
        .split('.')
        .map(|part| {
            if (part.len() > 1 && part.starts_with('0'))
                || !part.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            part.parse().ok()
        })
        .collect::<Option<Vec<_>>>()?;
    (version.len() <= 64 && (2..=4).contains(&parts.len())).then_some(parts)
}

fn bot_context(base: &str) -> Result<Option<Value>> {
    let batch = env::var("CATALOG_BATCH_ID").unwrap_or_default();
    let policy = env::var("CATALOG_POLICY_REVISION").unwrap_or_default();
    if batch.is_empty() && policy.is_empty() {
        return Ok(None);
    }
    let id = |key| {
        let value = env::var(key).ok()?;
        if value.starts_with('0') || value.len() > 15 || !value.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        value.parse::<u64>().ok()
    };
    if let (Some(repository), Some(run), Some(attempt)) = (
        id("GITHUB_REPOSITORY_ID"),
        id("GITHUB_RUN_ID"),
        id("GITHUB_RUN_ATTEMPT"),
    ) && hex(&batch, 64, false)
        && hex(&policy, 40, false)
        && env::var("GITHUB_SHA").as_deref() == Ok(base)
    {
        return Ok(Some(json!({
            "schema": 2, "batchId": batch, "baseSha": base, "policyRevision": policy,
            "repositoryId": repository, "runId": run, "runAttempt": attempt
        })));
    }
    Err("invalid ryro-bot preparation context".into())
}

fn maintenance(root: &Path, checkout: &Path, action: &str, args: &[&str]) -> Result {
    let mut command = if env::var("CATALOG_UPDATE_CONTAINER").as_deref() == Ok("true") {
        let uid = line(Command::new("id").arg("-u"))?;
        let gid = line(Command::new("id").arg("-g"))?;
        let mut docker = Command::new("docker");
        docker
            .args([
                "run",
                "--rm",
                "--user",
                &format!("{uid}:{gid}"),
                "--dns-option",
                "single-request",
            ])
            .args([
                "--mount",
                &format!(
                    "type=bind,src={},dst=/catalog,readonly={}",
                    checkout.display(),
                    action != "add"
                ),
            ])
            .args([
                "--mount",
                &format!(
                    "type=bind,src={},dst=/usr/local/bin/srx,readonly",
                    root.join(".core/target/catalog-candidate/srx").display()
                ),
            ])
            .args([
                "syrox-maintenance:ci",
                "/usr/local/bin/srx",
                "catalog",
                action,
                "/catalog",
            ]);
        docker
    } else {
        let mut srx = Command::new(env::var_os("SRX").unwrap_or_else(|| "srx".into()));
        srx.args(["catalog", action]).arg(checkout);
        srx
    };
    if !command
        .current_dir(root)
        .env("LC_ALL", "C")
        .args(args)
        .status()?
        .success()
    {
        return Err(format!("srx catalog {action} failed").into());
    }
    Ok(())
}

fn validate_evidence(bytes: &[u8], package: &str, version: &str) -> Result {
    let doc: Value = serde_json::from_slice(bytes)?;
    let is_https = |v: &Value| v.as_str().is_some_and(|url| url.starts_with("https://"));
    if doc["name"] != package
        || doc["version"] != version
        || !doc["signing_authority"]["signing_key"]
            .as_str()
            .is_some_and(|key| hex(key, 40, true))
        || !doc["combinations"].as_array().is_some_and(|entries| {
            !entries.is_empty()
                && entries.iter().all(|entry| {
                    let selector = &entry["package"];
                    selector["name"] == package
                        && selector["version"] == version
                        && selector["source_sha256"]
                            .as_str()
                            .is_some_and(|pin| hex(pin, 64, false))
                        && is_https(&selector["source_url"])
                        && is_https(&selector["signature_url"])
                })
        })
    {
        return Err("invalid signed-source evidence".into());
    }
    Ok(())
}

fn pin(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

const MAX_BOT_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_BOT_FILES_BYTES: usize = 6 * 1024 * 1024;
const MAX_PREPARED_JSON_BYTES: usize = 8 * 1024 * 1024;

fn checked_file_total(path: &str, size: usize, previous: usize) -> Result<usize> {
    if size > MAX_BOT_FILE_BYTES {
        return Err(
            format!("{path} is {size} bytes (per-file limit: {MAX_BOT_FILE_BYTES} bytes)").into(),
        );
    }
    let total = previous + size;
    if total > MAX_BOT_FILES_BYTES {
        return Err(format!(
            "adding {path} ({size} bytes) brings the prepared files to {total} bytes (combined limit: {MAX_BOT_FILES_BYTES} bytes)"
        ).into());
    }
    Ok(total)
}

fn bot_files(checkout: &Path, base: &str, allowed: &[&str]) -> Result<Vec<Value>> {
    let changed =
        output(git(checkout).args(["diff", "--cached", "--name-only", "--no-renames", "-z"]))?;
    let mut files = Vec::new();
    let mut total = 0;
    for path in changed.split(|&b| b == 0).filter(|path| !path.is_empty()) {
        let path = std::str::from_utf8(path)?;
        if !allowed.contains(&path)
            || !line(git(checkout).args(["ls-files", "-s", "--", path]))?.starts_with("100644 ")
        {
            return Err(format!("unexpected staged update file: {path}").into());
        }
        let entry = line(git(checkout).args([
            "ls-tree",
            "--format=%(objectmode) %(objecttype) %(objectname)",
            base,
            "--",
            path,
        ]))?;
        let before = if entry.is_empty() {
            None
        } else {
            Some(
                entry
                    .strip_prefix("100644 blob ")
                    .filter(|oid| hex(oid, 40, false))
                    .ok_or("expected a regular base file")?,
            )
        };
        let blob = format!(":{path}");
        let size = line(git(checkout).args(["cat-file", "-s", &blob]))?.parse::<usize>()?;
        total = checked_file_total(path, size, total)?;
        let bytes = output(git(checkout).args(["cat-file", "blob", &blob]))?;
        files.push(json!({
            "path": path, "beforeBlob": before, "sha256": pin(&bytes),
            "content": STANDARD.encode(bytes)
        }));
    }
    Ok(files)
}

pub(super) fn prepare(package: &str, version: &str, destination: &Path) -> Result {
    let parts = version_parts(version).ok_or("expected an exact numeric upstream version")?;
    if package.len() > 64
        || !package
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_lowercase)
        || !package
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err("expected an exact package name".into());
    }
    let root = env::current_dir()?;
    let root = line(git(&root).args(["rev-parse", "--show-toplevel"]))?;
    let root = Path::new(&root);
    let destination = root.join(destination);
    let base = line(git(root).args(["rev-parse", "HEAD"]))?;
    let mut bot = bot_context(&base)?;
    let scratch = if let Some(temp) = env::var_os("RUNNER_TEMP") {
        tempfile::tempdir_in(temp)?
    } else {
        tempfile::tempdir()?
    };
    let checkout = scratch.path().join("candidate");
    output(
        git(root)
            .args(["clone", "--quiet", "--shared", "--no-checkout", "--"])
            .arg(root)
            .arg(&checkout),
    )?;
    output(git(&checkout).args([
        "-c",
        "core.hooksPath=/dev/null",
        "checkout",
        "--quiet",
        "--detach",
        &base,
    ]))?;
    let lock: Value = serde_json::from_slice(&fs::read(checkout.join("Catalog.lock"))?)?;
    let latest = lock["versions"]
        .as_array()
        .ok_or("missing locked versions")?
        .iter()
        .map(|entry| &entry["package"])
        .filter(|entry| entry["name"] == package)
        .filter_map(|entry| version_parts(entry["version"].as_str()?))
        .max();
    if latest.is_none_or(|latest| parts <= latest) {
        return Err(format!(
            "refusing {package} {version}: not newer than the latest registered exact version"
        )
        .into());
    }
    for (action, args) in [
        ("add", [package, version].as_slice()),
        ("generate", &["--check"]),
        ("check", &[]),
        ("lock", &["--check"]),
    ] {
        maintenance(root, &checkout, action, args)?;
    }
    let candidate = Some((package, version));
    let missing = release::missing_dependency_profiles(&checkout, candidate)?;
    let missing_sources = release::missing_source_license_reviews(&checkout, candidate)?;
    let name = format!("{package}-{version}");
    let change = format!("changes/{name}.json");
    let allowed = [
        "catalog.toml",
        "Catalog.lock",
        "Syrox.lock",
        &format!("recipes/packages/{package}/releases.srx"),
        &change,
    ];
    output(git(&checkout).args(["add", "--"]).args(allowed))?;
    let evidence = output(git(&checkout).args(["cat-file", "blob", &format!(":{change}")]))?;
    validate_evidence(&evidence, package, version)?;
    let patch = output(git(&checkout).args([
        "diff",
        "--cached",
        "--no-ext-diff",
        "--binary",
        "--full-index",
    ]))?;
    if patch.is_empty() {
        return Err("empty candidate patch".into());
    }
    let prepared = if let Some(doc) = &mut bot {
        doc["missingRuntimeProfiles"] = json!(missing);
        doc["files"] = json!(bot_files(&checkout, &base, &allowed)?);
        let bytes = json_line(doc)?;
        if bytes.len() > MAX_PREPARED_JSON_BYTES {
            return Err(format!(
                "prepared.json is {} bytes after base64 and JSON encoding (artifact limit: {MAX_PREPARED_JSON_BYTES} bytes)",
                bytes.len()
            ).into());
        }
        Some(bytes)
    } else {
        None
    };
    let mut draft = format!(
        "Prepares `{package} {version}` from its pinned upstream signing authority. Defaults remain unchanged.\n\n\
         Base commit: `{base}`. Signed source, generated catalog and exact locks checked.\n\n"
    );
    if !missing_sources.is_empty() {
        draft.push_str(
            "### Source and license review required before qualification\n\n\
            Review and update `security/package-licenses.json` for:\n\n",
        );
        for row in &missing_sources {
            let [name, version, reason] =
                ["package", "version", "reason"].map(|key| row[key].as_str().unwrap_or_default());
            if let Some(consumer) = row.get("required_by") {
                let [package, release, variant, target] =
                    ["package", "version", "variant", "target"]
                        .map(|key| consumer[key].as_str().unwrap_or_default());
                writeln!(
                    draft,
                    "- `{name}` / `{version}`, required by `{package}` / `{release}` / `{variant}` / `{target}` ({reason})"
                )?;
            } else {
                let [url, sha256] = ["source_url", "source_sha256"]
                    .map(|key| row[key].as_str().unwrap_or_default());
                writeln!(
                    draft,
                    "- `{name}` / `{version}` / `{url}` / SHA-256 `{sha256}` ({reason})"
                )?;
            }
        }
        draft.push('\n');
    }
    if !missing.is_empty() {
        draft.push_str(
            "### Runtime dependency review required before qualification\n\n\
            Review and update `security/runtime-dependencies.json` for:\n\n",
        );
        for row in &missing {
            let fields = ["package", "version", "variant", "target"]
                .map(|key| row[key].as_str().unwrap_or_default());
            let [name, version, variant, target] = fields;
            writeln!(draft, "- `{name}` / `{version}` / `{variant}` / `{target}`")?;
        }
        draft.push('\n');
    }
    let status = match (missing_sources.is_empty(), missing.is_empty()) {
        (true, true) => "prepared",
        (true, false) => "needs_runtime_review",
        (false, true) => "needs_source_license_review",
        (false, false) => "needs_source_license_and_runtime_review",
    };
    draft
        .push_str("Human review, native qualification and the release gates are still required.\n");
    let index = json_line(&json!([{
        "name": package, "version": version, "base_sha": base,
        "patch": format!("{name}.patch"), "sha256": pin(&patch),
        "evidence": format!("{name}.json"), "evidence_sha256": pin(&evidence),
        "draft_body": "draft.md", "status": status, "missing_runtime_profiles": missing,
        "missing_source_license_reviews": missing_sources
    }]))?;

    fs::create_dir(&destination)?;
    fs::write(destination.join(format!("{name}.patch")), patch)?;
    fs::write(destination.join(format!("{name}.json")), evidence)?;
    fs::write(destination.join("draft.md"), &draft)?;
    fs::write(destination.join("index.json"), index)?;
    if let Some(bytes) = prepared {
        fs::write(destination.join("prepared.json"), bytes)?;
    }
    if let Some(summary) = env::var_os("GITHUB_STEP_SUMMARY") {
        use std::io::Write as _;
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(summary)?
            .write_all(draft.as_bytes())?;
    }
    Ok(())
}

fn json_line(value: &Value) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_budget_accepts_the_boundaries_and_reports_the_offending_path_and_sizes() {
        let total = checked_file_total("Catalog.lock", MAX_BOT_FILE_BYTES, 0).unwrap();
        let rest = MAX_BOT_FILES_BYTES - total;
        assert_eq!(
            checked_file_total("Syrox.lock", rest, total).unwrap(),
            MAX_BOT_FILES_BYTES
        );
        let file = checked_file_total("Catalog.lock", MAX_BOT_FILE_BYTES + 1, 0).unwrap_err();
        assert_eq!(
            file.to_string(),
            "Catalog.lock is 4194305 bytes (per-file limit: 4194304 bytes)"
        );
        let all = checked_file_total("Syrox.lock", rest + 1, total).unwrap_err();
        assert_eq!(
            all.to_string(),
            "adding Syrox.lock (2097153 bytes) brings the prepared files to 6291457 bytes (combined limit: 6291456 bytes)"
        );
    }
}
