//! Promote the verified draft by ID and check the immutable release and tag.
use super::{Result, digest, output};
use serde_json::Value;
use std::{collections::BTreeMap, env, path::Path};

fn release_id(text: &str) -> Result<u64> {
    let id: u64 = text.parse()?;
    if id == 0 || id.to_string() != text {
        return Err("expected a positive decimal release ID".into());
    }
    Ok(id)
}

fn tag(sha: &str) -> Result<String> {
    if sha.len() != 40
        || !sha
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("expected an exact catalog commit SHA".into());
    }
    Ok(format!("catalog-{sha}"))
}

fn api(args: &[&str]) -> Result<Value> {
    Ok(serde_json::from_str(&output("gh", args)?)?)
}

fn identity(release: &Value, id: u64, sha: &str, tag: &str) -> Result {
    if release["id"].as_u64() != Some(id)
        || release["tag_name"] != tag
        || release["target_commitish"] != sha
    {
        return Err(format!("release {id} does not match the catalog tag and commit").into());
    }
    Ok(())
}

fn local_assets(paths: &[&str]) -> Result<BTreeMap<String, String>> {
    if paths.is_empty() {
        return Err("expected catalog release assets".into());
    }
    let mut assets = BTreeMap::new();
    for path in paths {
        let path = Path::new(path);
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("invalid catalog release asset name")?;
        if assets
            .insert(name.to_owned(), format!("sha256:{}", digest(path)?))
            .is_some()
        {
            return Err(format!("duplicate catalog release asset: {name}").into());
        }
    }
    Ok(assets)
}

fn checked_assets<'a>(
    release: &'a Value,
    expected: &BTreeMap<String, String>,
) -> Result<BTreeMap<&'a str, u64>> {
    let assets = release["assets"]
        .as_array()
        .filter(|assets| assets.len() == expected.len())
        .ok_or("catalog release asset count mismatch")?;
    let mut ids = BTreeMap::new();
    for asset in assets {
        let name = asset["name"].as_str().ok_or("missing release asset name")?;
        let id = asset["id"]
            .as_u64()
            .filter(|id| *id > 0)
            .ok_or("missing numeric release asset ID")?;
        let digest = expected
            .get(name)
            .ok_or_else(|| format!("unexpected release asset: {name}"))?;
        if asset["state"] != "uploaded"
            || asset["digest"] != *digest
            || ids.insert(name, id).is_some()
        {
            return Err(format!("catalog release asset mismatch: {name}").into());
        }
    }
    Ok(ids)
}

fn check_published(
    repo: &str,
    release: &Value,
    tag: &str,
    sha: &str,
    api: &mut impl FnMut(&[&str]) -> Result<Value>,
) -> Result {
    if release["tag_name"] != tag || release["draft"] != false || release["immutable"] != true {
        return Err(format!("release {tag} is not a published immutable release").into());
    }
    let commit = api(&["api", &format!("repos/{repo}/commits/tags/{tag}")])?;
    if commit["sha"] != sha {
        return Err(format!("release tag {tag} does not resolve to the expected commit").into());
    }
    Ok(())
}

pub(crate) fn verify(sha: &str) -> Result {
    let repo = env::var("GITHUB_REPOSITORY")?;
    let tag = tag(sha)?;
    let release = api(&["api", &format!("repos/{repo}/releases/tags/{tag}")])?;
    check_published(&repo, &release, &tag, sha, &mut api)
}

pub(crate) fn publish_draft(sha: &str, id: &str, paths: &[&str]) -> Result {
    let repo = env::var("GITHUB_REPOSITORY")?;
    promote(&repo, sha, release_id(id)?, &local_assets(paths)?, api)
}

fn promote(
    repo: &str,
    sha: &str,
    id: u64,
    expected: &BTreeMap<String, String>,
    mut api: impl FnMut(&[&str]) -> Result<Value>,
) -> Result {
    let tag = tag(sha)?;
    let endpoint = format!("repos/{repo}/releases/{id}");
    let draft = api(&["api", &endpoint])?;
    identity(&draft, id, sha, &tag)?;
    if draft["draft"] != true {
        return Err(format!("release {id} is no longer a draft").into());
    }
    let draft_assets = checked_assets(&draft, expected)?;
    api(&["api", "--method", "PATCH", &endpoint, "-F", "draft=false"])?;
    let release = api(&["api", &endpoint])?;
    identity(&release, id, sha, &tag)?;
    if checked_assets(&release, expected)? != draft_assets {
        return Err(format!("release {id} assets were replaced during publication").into());
    }
    check_published(repo, &release, &tag, sha, &mut api)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const REPO: &str = "owner/catalog";
    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const RELEASE: &str = "repos/owner/catalog/releases/7";

    #[test]
    fn publish_only_the_checked_id_and_verify_its_immutable_assets_and_tag() {
        let tag = tag(SHA).unwrap();
        let expected = BTreeMap::from([("asset".into(), "sha256:checked".into())]);
        let draft = json!({
            "id":7,"tag_name":tag,"target_commitish":SHA,"draft":true,"immutable":false,
            "assets":[{"id":123,"name":"asset","digest":"sha256:checked","state":"uploaded"}]
        });
        let mut published = draft.clone();
        published["draft"] = json!(false);
        published["immutable"] = json!(true);
        let commit = json!({"sha":SHA});
        let check =
            |before: &Value, after: &Value, resolved: &Value, calls: usize, accepted: bool| {
                let commit_endpoint = format!("repos/{REPO}/commits/tags/{tag}");
                let endpoints: [(&[&str], &Value); 4] = [
                    (&["api", RELEASE], before),
                    (
                        &["api", "--method", "PATCH", RELEASE, "-F", "draft=false"],
                        after,
                    ),
                    (&["api", RELEASE], after),
                    (&["api", &commit_endpoint], resolved),
                ];
                let mut count = 0;
                let result = promote(REPO, SHA, 7, &expected, |args| {
                    let (expected, result) = endpoints[count];
                    assert_eq!(args, expected);
                    count += 1;
                    Ok(result.clone())
                });
                assert_eq!(result.is_ok(), accepted);
                assert_eq!(count, calls);
            };
        check(&draft, &published, &commit, 4, true);
        check(
            &draft,
            &published,
            &json!({"sha":"another commit"}),
            4,
            false,
        );

        for field in ["id", "target_commitish", "tag_name", "draft", "assets"] {
            let mut wrong = draft.clone();
            wrong[field] = Value::Null;
            check(&wrong, &published, &commit, 1, false);
        }
        for field in [
            "id",
            "target_commitish",
            "tag_name",
            "draft",
            "immutable",
            "assets",
        ] {
            let mut wrong = published.clone();
            wrong[field] = Value::Null;
            check(&draft, &wrong, &commit, 3, false);
        }
        for (field, wrong) in [
            ("name", json!("another asset")),
            ("digest", json!("sha256:changed")),
            ("state", json!("starter")),
        ] {
            let mut divergent = draft.clone();
            divergent["assets"][0][field] = wrong.clone();
            check(&divergent, &published, &commit, 1, false);
            let mut divergent = published.clone();
            divergent["assets"][0][field] = wrong;
            check(&draft, &divergent, &commit, 3, false);
        }
        let mut replaced = published.clone();
        replaced["assets"][0]["id"] = json!(456);
        check(&draft, &replaced, &commit, 3, false);
    }

    #[test]
    fn release_identity_inputs_are_canonical() {
        assert!(tag("main").is_err());
        assert!(tag(&"A".repeat(40)).is_err());
        assert_eq!(release_id("7").unwrap(), 7);
        for invalid in ["", "0", "07", "+7", "7\n8", "7/8", "18446744073709551616"] {
            assert!(release_id(invalid).is_err());
        }
    }
}
