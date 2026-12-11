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
                    row["package"]["version"] = json!(version);
                    row
                })
                .collect();
            doc["versions"].as_array_mut().unwrap().extend(added);
            write_json(&lock, doc);
            for path in ["catalog.toml", "Syrox.lock", RELEASES] {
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
                        "source_sha256": "a".repeat(64), "source_url": "https://example.invalid/archive",
                        "signature_url": "https://example.invalid/signature"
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
    for file in ["catalog.toml", "Syrox.lock", RECIPE, RELEASES] {
        fs::write(root.join(file), "fixture\n").unwrap();
    }
    let recipe_pin = pin(b"fixture\n");
    let scope =
        pin(format!("srx-catalog-runtime-dependencies-v1\n{RECIPE}\0{recipe_pin}\n").as_bytes());
    write_json(
        &root.join("Catalog.lock"),
        json!({
            "versions": TARGETS.map(|system| json!({
                "identity": "fixture",
                "package": {"name":"nginx", "version":"1.0", "variant":"minimal", "system":system, "source":"upstream"},
                "inputs": {RECIPE: &recipe_pin}
            }))
        }),
    );
    write_json(
        &root.join("security/runtime-dependencies.json"),
        json!({
            "schema": 1,
            "profiles": TARGETS.map(|system| json!({
                "name":"nginx", "versions":["1.0","1.2"], "variant":"minimal", "system":system,
                "recipe_sha256": &scope
            }))
        }),
    );
    git(&root, &["init", "--quiet"]);
    git(&root, &["add", "."]);
    git(
        &root,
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
            "fixture",
        ],
    );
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
    assert_eq!(index["status"], "needs_runtime_review");
    assert_eq!(index["missing_runtime_profiles"], missing);
    let draft = fs::read_to_string(manual.join("draft.md")).unwrap();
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

    let reviewed = scratch.path().join("reviewed");
    check_success("1.2", &reviewed, None);
    let index = &read_json(&reviewed.join("index.json"))[0];
    assert_eq!(index["status"], "prepared");
    assert_eq!(index["missing_runtime_profiles"], json!([]));

    for (version, sha, expected) in [
        ("1.1", Some(POLICY), "invalid ryro-bot preparation context"),
        ("1.0", None, "not newer"),
        ("1.3", None, "srx catalog add failed"),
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
    println!(
        "update preparation: exact base, reviewed and missing profiles, bot evidence, and rejection cases passed"
    );
}
