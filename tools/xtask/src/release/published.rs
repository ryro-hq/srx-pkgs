//! Read the published release and its tag with ordinary repository access.
use super::{Result, output};
use serde_json::Value;
use std::env;

pub(crate) fn verify(sha: &str) -> Result {
    let repo = env::var("GITHUB_REPOSITORY")?;
    check(&repo, sha, |endpoint| {
        // gh inherits the publish job's GH_TOKEN; neither endpoint reads settings.
        Ok(serde_json::from_str(&output("gh", &["api", endpoint])?)?)
    })
}

pub(crate) fn publish_draft(sha: &str) -> Result {
    let repo = env::var("GITHUB_REPOSITORY")?;
    let tag = tag(sha)?;
    output(
        "gh",
        &["release", "edit", &tag, "--repo", &repo, "--draft=false"],
    )?;
    verify(sha)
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

fn check(repo: &str, sha: &str, mut get: impl FnMut(&str) -> Result<Value>) -> Result {
    let tag = tag(sha)?;
    let release = get(&format!("repos/{repo}/releases/tags/{tag}"))?;
    if release["tag_name"] != tag || release["immutable"] != true || release["draft"] != false {
        return Err(format!("release {tag} is not a published immutable release").into());
    }
    let commit = get(&format!("repos/{repo}/commits/tags/{tag}"))?;
    if commit["sha"] != sha {
        return Err(format!("release tag {tag} does not resolve to the expected commit").into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn published_release_requires_immutability_and_the_exact_tag_target() {
        let sha = "a".repeat(40);
        let tag = format!("catalog-{sha}");
        let release_endpoint = format!("repos/owner/catalog/releases/tags/{tag}");
        let commit_endpoint = format!("repos/owner/catalog/commits/tags/{tag}");
        let published = json!({"tag_name":tag,"draft":false,"immutable":true});
        for (response, commit, accepted, calls) in [
            (None, json!(sha), false, 1),
            (Some(json!({"unexpected":true})), json!(sha), false, 1),
            (
                Some(json!({"tag_name":tag,"draft":false,"immutable":false})),
                json!(sha),
                false,
                1,
            ),
            (
                Some(json!({"tag_name":tag,"draft":true,"immutable":true})),
                json!(sha),
                false,
                1,
            ),
            (
                Some(json!({"tag_name":"other","draft":false,"immutable":true})),
                json!(sha),
                false,
                1,
            ),
            (Some(published.clone()), json!("b".repeat(40)), false, 2),
            (Some(published), json!(sha), true, 2),
        ] {
            let mut endpoints = [&release_endpoint, &commit_endpoint].into_iter();
            let mut count = 0;
            let result = check("owner/catalog", &sha, |path| {
                assert_eq!(path, endpoints.next().unwrap());
                count += 1;
                if path == release_endpoint {
                    response.clone().ok_or_else(|| "HTTP 403".into())
                } else {
                    Ok(json!({"sha": commit}))
                }
            });
            assert_eq!(count, calls);
            assert_eq!(result.is_ok(), accepted);
        }
        assert!(check("owner/catalog", "main", |_| unreachable!()).is_err());
    }
}
