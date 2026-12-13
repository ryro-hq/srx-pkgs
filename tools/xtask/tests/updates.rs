//! Exercise the real xtask and Git with a deterministic substitute for upstream srx.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::{env, fs, path::Path, process::Command};

const TARGETS: [&str; 2] = ["linux-x86_64-gnu", "linux-x86_64-musl"];
const RECIPE: &str = "recipes/packages/nginx/build.srx";
const RELEASES: &str = "recipes/packages/nginx/releases.srx";
const BATCH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const POLICY: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SOURCE_URL: &str = "https://example.invalid/archive";
const SIGNATURE_URL: &str = "https://example.invalid/signature";
const LICENSE_POLICY: &str = "security/package-licenses.json";
const RUNTIME_POLICY: &str = "security/runtime-dependencies.json";
const GLIBC_RECIPE: &str = "recipes/packages/glibc/releases.srx";
const GLIBC_URL: &str = "https://example.invalid/glibc";

fn source_pin(version: &str) -> String {
    pin(version.as_bytes())
}

fn release_toml(version: &str) -> String {
    let mut text = format!(
        "\n[[releases]]\nname = \"nginx\"\nversion = \"{version}\"\nsource_url = \"{SOURCE_URL}\"\nsource_sha256 = \"{}\"\nsource_maximum_bytes = 4096\nsignature_url = \"{SIGNATURE_URL}\"\nsource = \"{RELEASES}\"\n",
        source_pin(version)
    );
    for system in TARGETS {
        use std::fmt::Write as _;
        writeln!(
            text,
            r#"
[[releases.combinations]]
variant = "minimal"
system = "{system}"
recipe = "{RECIPE}"
factory = "nginx"
export = "nginx"
contract = "recipes/packages/nginx/contracts/minimal.srx"
contract_type = "Settings"
qualification = "qualification/nginx/checks.toml"
recipe_inputs = ["{RECIPE}"]"#
        )
        .unwrap();
    }
    text
}

fn reviewed_source(version: &str) -> Value {
    json!({
        "name": "nginx", "version": version, "url": SOURCE_URL, "sha256": source_pin(version),
        "license": "BSD-2-Clause", "purl": format!("pkg:generic/nginx@{version}"),
        "license_files": ["LICENSE"]
    })
}

fn pin(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn write_json(path: &Path, doc: Value) {
    fs::write(path, serde_json::to_vec(&doc).unwrap()).unwrap();
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn git(root: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(root)
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "git {args:?}: {:?}", output);
    String::from_utf8(output.stdout)
        .unwrap()
        .trim_end()
        .to_owned()
}

fn fixture_commit(root: &Path, message: &str) {
    git(
        root,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
            "commit",
            "--quiet",
            "-m",
            message,
        ],
    );
}

fn fixture_cli(action: &str, checkout: &Path, args: &[String]) {
    match action {
        "generate" | "lock" => assert_eq!(args, ["--check"]),
        "check" => assert!(args.is_empty()),
        "add" => {
            assert_eq!(args[0], "nginx");
            let version = &args[1];
            if version == "1.3" {
                std::process::exit(1);
            }
            let lock = checkout.join("Catalog.lock");
            let mut doc = read_json(&lock);
            let added: Vec<_> = doc["versions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    let mut row = row.clone();
                    let package = &mut row["package"];
                    package["version"] = json!(version);
                    package["source_sha256"] =
                        if version == "1.8" && package["system"] == TARGETS[1] {
                            json!(source_pin("other"))
                        } else {
                            json!(source_pin(version))
                        };
                    row
                })
                .collect();
            doc["versions"].as_array_mut().unwrap().extend(added);
            write_json(&lock, doc);
            let catalog = checkout.join("catalog.toml");
            let previous = fs::read_to_string(&catalog).unwrap();
            fs::write(catalog, format!("{previous}{}", release_toml(version))).unwrap();
            for path in ["Syrox.lock", RELEASES] {
                let path = checkout.join(path);
                let old = fs::read_to_string(&path).unwrap();
                fs::write(path, format!("{old}# {version}\n")).unwrap();
            }
            fs::create_dir(checkout.join("changes")).unwrap();
            write_json(
                &checkout.join(format!("changes/nginx-{version}.json")),
                json!({
                    "name": "nginx", "version": version, "signing_authority": {"signing_key": "A".repeat(40)},
                    "combinations": TARGETS.map(|system| json!({"package": {
                        "name": "nginx", "version": version, "variant": "minimal", "system": system,
                        "source_sha256": source_pin(version), "source_url": SOURCE_URL,
                        "signature_url": SIGNATURE_URL
                    }}))
                }),
            );
        }
        _ => panic!("unexpected fixture command {action}"),
    }
}

fn main() {
    // xtask invokes this same test binary as SRX; all Git and artifact work stays real.
    let args: Vec<_> = env::args().skip(1).collect();
    if let [catalog, action, checkout, rest @ ..] = args.as_slice() {
        assert_eq!(catalog, "catalog");
        fixture_cli(action, Path::new(checkout), rest);
        return;
    }

    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().join("catalog");
    fs::create_dir_all(root.join("recipes/packages/nginx")).unwrap();
    fs::create_dir(root.join("security")).unwrap();
    let catalog = format!(
        r#"schema = 2

[defaults]
nginx = "1.0"

[[channels]]
name = "nginx"
releases = "https://example.invalid/releases"
origin = "https://example.invalid/"
archive_prefix = "nginx-"
archive_suffix = ".tar.gz"
signing_key = "{}"
key_file = "keys/nginx.asc"
release_policy = "numeric"
{}"#,
        "A".repeat(40),
        release_toml("1.0")
    );
    fs::write(root.join("catalog.toml"), catalog).unwrap();
    for file in ["Syrox.lock", RECIPE, RELEASES] {
        fs::write(root.join(file), "fixture\n").unwrap();
    }
    let glibc_sha = source_pin("glibc");
    let glibc_recipe = format!("let url = \"{GLIBC_URL}\"; let sha256 = \"{glibc_sha}\";\n");
    fs::create_dir_all(root.join("recipes/packages/glibc")).unwrap();
    fs::write(root.join(GLIBC_RECIPE), &glibc_recipe).unwrap();
    let glibc_recipe_pin = pin(glibc_recipe.as_bytes());
    let recipe_pin = pin(b"fixture\n");
    let recipe_scope = |system| {
        let mut scope = String::from("srx-catalog-runtime-dependencies-v1\n");
        if system == TARGETS[0] {
            scope.push_str(&format!("{GLIBC_RECIPE}\0{glibc_recipe_pin}\n"));
        }
        scope.push_str(&format!("{RECIPE}\0{recipe_pin}\n"));
        pin(scope.as_bytes())
    };
    write_json(
        &root.join("Catalog.lock"),
        json!({
            "versions": TARGETS.map(|system| json!({
                "identity": "fixture",
                "package": {
                    "name":"nginx", "version":"1.0", "variant":"minimal", "system":system,
                    "source": RELEASES, "source_url": SOURCE_URL, "source_sha256": source_pin("1.0"),
                    "signature_url": SIGNATURE_URL
                },
                "inputs": if system == TARGETS[0] {
                    json!({RECIPE: &recipe_pin, GLIBC_RECIPE: &glibc_recipe_pin})
                } else {
                    json!({RECIPE: &recipe_pin})
                }
            }))
        }),
    );
    write_json(
        &root.join(RUNTIME_POLICY),
        json!({
            "schema": 1,
            "profiles": TARGETS.map(|system| json!({
                "name":"nginx", "versions":["1.0","1.2","1.4","1.6"], "variant":"minimal", "system":system,
                "recipe_sha256": recipe_scope(system),
                "runtime": if system == TARGETS[0] {
                    json!({"loader": "glibc@2.44", "library_0": "glibc@2.44"})
                } else {
                    json!({})
                },
                "static_host": if system == TARGETS[0] { json!([]) } else { json!(["musl-dev"]) }
            }))
        }),
    );
    let mut divergent_digest = reviewed_source("1.4");
    divergent_digest["sha256"] = json!(source_pin("wrong"));
    let mut divergent_url = reviewed_source("1.6");
    divergent_url["url"] = json!("https://example.invalid/other");
    write_json(
        &root.join(LICENSE_POLICY),
        json!({
            "schema": 1,
            "packages": [
                reviewed_source("1.0"), reviewed_source("1.2"), divergent_digest,
                reviewed_source("1.5"), divergent_url,
                {"name": "glibc", "version": "2.44", "url": GLIBC_URL, "sha256": &glibc_sha,
                 "license": "LGPL-2.1-or-later", "purl": "pkg:generic/glibc@2.44",
                 "license_files": ["COPYING"], "recipe_source": GLIBC_RECIPE}
            ]
        }),
    );
    git(&root, &["init", "--quiet"]);
    git(&root, &["add", "."]);
    fixture_commit(&root, "fixture");
    let base = git(&root, &["rev-parse", "HEAD"]);
    let prepare = |version: &str, destination: &Path, bot_sha: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_xtask"));
        command
            .current_dir(&root)
            .env("SRX", env::current_exe().unwrap())
            .env("CATALOG_UPDATE_CONTAINER", "false")
            .env_remove("GITHUB_STEP_SUMMARY")
            .env_remove("CATALOG_BATCH_ID")
            .env_remove("CATALOG_POLICY_REVISION")
            .args(["updates", "prepare", "nginx", version, "--output"])
            .arg(destination);
        if let Some(sha) = bot_sha {
            command
                .env("CATALOG_BATCH_ID", BATCH)
                .env("CATALOG_POLICY_REVISION", POLICY)
                .env("GITHUB_SHA", sha)
                .env("GITHUB_REPOSITORY_ID", "9")
                .env("GITHUB_RUN_ID", "42")
                .env("GITHUB_RUN_ATTEMPT", "2");
        }
        command.output().unwrap()
    };
    let check_success = |version, path: &Path, bot_sha| {
        let result = prepare(version, path, bot_sha);
        assert!(result.status.success(), "{result:?}");
    };

    let manual = scratch.path().join("manual");
    check_success("1.1", &manual, None);
    let index = &read_json(&manual.join("index.json"))[0];
    let missing = json!(TARGETS.map(|target| json!({
        "package":"nginx", "version":"1.1", "variant":"minimal", "target":target
    })));
    let patch = manual.join("nginx-1.1.patch");
    let evidence = fs::read(manual.join("nginx-1.1.json")).unwrap();
    assert_eq!(index["base_sha"], base);
    assert_eq!(index["sha256"], pin(&fs::read(&patch).unwrap()));
    assert_eq!(index["evidence_sha256"], pin(&evidence));
    assert_eq!(index["status"], "needs_source_license_and_runtime_review");
    assert_eq!(index["missing_runtime_profiles"], missing);
    assert_eq!(
        index["missing_source_license_reviews"],
        json!([{
            "package":"nginx", "version":"1.1", "source_url": SOURCE_URL,
            "source_sha256": source_pin("1.1"), "reason":"nginx@1.1 lacks reviewed source/license policy"
        }])
    );
    let draft = fs::read_to_string(manual.join("draft.md")).unwrap();
    assert!(draft.contains("Source and license review required before qualification"));
    assert!(draft.contains(&source_pin("1.1")));
    for target in TARGETS {
        assert!(draft.contains(&format!("`nginx` / `1.1` / `minimal` / `{target}`")));
    }
    git(&root, &["apply", "--check", patch.to_str().unwrap()]);
    assert!(!manual.join("prepared.json").exists());

    let bot = scratch.path().join("bot");
    check_success("1.1", &bot, Some(&base));
    let doc = read_json(&bot.join("prepared.json"));
    assert_eq!(doc["schema"], 2);
    assert_eq!(doc["baseSha"], base);
    assert_eq!(doc["batchId"], BATCH);
    assert_eq!(doc["policyRevision"], POLICY);
    assert_eq!(doc["repositoryId"], 9);
    assert_eq!(doc["runId"], 42);
    assert_eq!(doc["runAttempt"], 2);
    assert_eq!(doc["missingRuntimeProfiles"], missing);
    assert_eq!(doc.as_object().unwrap().len(), 9);
    assert!(doc.get("missingSourceLicenseReviews").is_none());
    let files = doc["files"].as_array().unwrap();
    assert_eq!(files.len(), 5);
    for entry in files {
        let path = entry["path"].as_str().unwrap();
        let bytes = STANDARD.decode(entry["content"].as_str().unwrap()).unwrap();
        assert_eq!(entry["sha256"], pin(&bytes));
        if path == "changes/nginx-1.1.json" {
            assert!(entry["beforeBlob"].is_null());
            assert_eq!(bytes, evidence);
        } else {
            assert_eq!(
                entry["beforeBlob"],
                git(&root, &["rev-parse", &format!("{base}:{path}")])
            );
        }
    }

    let precheck = || {
        Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(["qualification", "precheck"])
            .arg(&root)
            .output()
            .unwrap()
    };
    let check_patch = |version: &str, destination: &Path, expected: Option<&str>| {
        let patch = destination.join(format!("nginx-{version}.patch"));
        let path = patch.to_str().unwrap();
        git(&root, &["apply", path]);
        let result = precheck();
        git(&root, &["apply", "-R", path]);
        assert_eq!(result.status.success(), expected.is_none(), "{result:?}");
        if let Some(expected) = expected {
            assert!(
                String::from_utf8_lossy(&result.stderr).contains(expected),
                "{result:?}"
            );
        }
    };

    check_patch(
        "1.1",
        &manual,
        Some("nginx@1.1 lacks reviewed source/license policy"),
    );
    let reviewed = scratch.path().join("reviewed");
    check_success("1.2", &reviewed, None);
    let index = &read_json(&reviewed.join("index.json"))[0];
    assert_eq!(index["status"], "prepared");
    assert_eq!(index["missing_runtime_profiles"], json!([]));
    assert_eq!(index["missing_source_license_reviews"], json!([]));
    check_patch("1.2", &reviewed, None);

    for version in ["1.4", "1.6"] {
        let divergent = scratch.path().join(version);
        check_success(version, &divergent, None);
        let index = &read_json(&divergent.join("index.json"))[0];
        assert_eq!(index["status"], "needs_source_license_review");
        assert_eq!(index["missing_runtime_profiles"], json!([]));
        assert_eq!(
            index["missing_source_license_reviews"][0]["reason"],
            "reviewed source URL or digest differs from the lock"
        );
        check_patch(
            version,
            &divergent,
            Some("reviewed source URL or digest differs from the lock"),
        );
    }
    let runtime_only = scratch.path().join("runtime-only");
    check_success("1.5", &runtime_only, None);
    let index = &read_json(&runtime_only.join("index.json"))[0];
    assert_eq!(index["status"], "needs_runtime_review");
    assert_eq!(index["missing_source_license_reviews"], json!([]));
    check_patch(
        "1.5",
        &runtime_only,
        Some("\"missing_runtime_profiles\":[{"),
    );

    let license_policy = root.join(LICENSE_POLICY);
    let reviewed_policy = read_json(&license_policy);
    let mut conflicting = reviewed_policy.clone();
    conflicting["packages"]
        .as_array_mut()
        .unwrap()
        .push(reviewed_source("1.0"));
    write_json(&license_policy, conflicting);
    let result = precheck();
    assert!(!result.status.success());
    assert!(
        String::from_utf8_lossy(&result.stderr)
            .contains("nginx@1.0 has conflicting source/license policy")
    );
    let mut missing_glibc = reviewed_policy.clone();
    missing_glibc["packages"]
        .as_array_mut()
        .unwrap()
        .retain(|row| row["name"] != "glibc");
    write_json(&license_policy, missing_glibc.clone());
    let result = precheck();
    assert!(!result.status.success());
    let diagnostic = String::from_utf8_lossy(&result.stderr);
    assert!(
        diagnostic.contains("glibc@2.44 lacks reviewed source/license policy"),
        "{diagnostic}"
    );
    assert!(
        diagnostic.contains("\"required_by\":{\"package\":\"nginx\",\"target\":\"linux-x86_64-gnu\",\"variant\":\"minimal\",\"version\":\"1.0\"}"),
        "{diagnostic}"
    );

    for (key, value, expected) in [
        (
            "license",
            json!("NOASSERTION"),
            "missing reviewed upstream license or purl",
        ),
        (
            "license_archive",
            json!({}),
            "invalid reviewed upstream license archive",
        ),
    ] {
        let mut malformed = reviewed_policy.clone();
        malformed["packages"][0][key] = value;
        write_json(&license_policy, malformed);
        let result = precheck();
        assert!(!result.status.success());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(expected),
            "{result:?}"
        );
    }
    git(&root, &["restore", "--", LICENSE_POLICY]);

    for (version, sha, expected) in [
        ("1.1", Some(POLICY), "invalid ryro-bot preparation context"),
        ("1.0", None, "not newer"),
        ("1.3", None, "srx catalog add failed"),
        ("1.8", None, "nginx@1.8 has inconsistent locked source pins"),
    ] {
        let rejected = scratch.path().join("rejected");
        let result = prepare(version, &rejected, sha);
        assert!(!result.status.success());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(expected),
            "{result:?}"
        );
        assert!(!rejected.exists());
    }
    assert_eq!(git(&root, &["status", "--porcelain"]), "");
    assert_eq!(git(&root, &["rev-parse", "HEAD"]), base);
    write_json(&license_policy, missing_glibc);
    let runtime_policy = root.join(RUNTIME_POLICY);
    let mut profiles = read_json(&runtime_policy);
    for profile in profiles["profiles"].as_array_mut().unwrap() {
        profile["versions"]
            .as_array_mut()
            .unwrap()
            .retain(|version| version != "1.0");
    }
    write_json(&runtime_policy, profiles);
    git(&root, &["add", "--", LICENSE_POLICY, RUNTIME_POLICY]);
    fixture_commit(&root, "drop reviews from the fixture");
    let changed_base = git(&root, &["rev-parse", "HEAD"]);
    let dependent = scratch.path().join("dependent");
    check_success("1.2", &dependent, Some(&changed_base));
    let index = &read_json(&dependent.join("index.json"))[0];
    assert_eq!(index["status"], "needs_source_license_review");
    assert_eq!(index["missing_runtime_profiles"], json!([]));
    assert_eq!(
        index["missing_source_license_reviews"],
        json!([{
            "package":"glibc", "version":"2.44", "reason":"glibc@2.44 lacks reviewed source/license policy",
            "required_by":{"package":"nginx", "version":"1.2", "variant":"minimal", "target":TARGETS[0]}
        }])
    );
    let draft = fs::read_to_string(dependent.join("draft.md")).unwrap();
    assert!(draft.contains(&format!(
        "`glibc` / `2.44`, required by `nginx` / `1.2` / `minimal` / `{}`",
        TARGETS[0]
    )));
    let doc = read_json(&dependent.join("prepared.json"));
    assert_eq!(doc["missingRuntimeProfiles"], json!([]));
    assert!(doc.get("missingSourceLicenseReviews").is_none());

    println!(
        "update preparation: exact base, qualification policy, bot evidence, and rejection cases passed"
    );
}
