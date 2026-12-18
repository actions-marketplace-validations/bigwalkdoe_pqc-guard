//! Minimal OCI registry client: image reference parsing and bounded pulls.

/// A parsed container image reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReference {
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

impl ImageReference {
    /// Registry host to send requests to (Docker Hub uses a different API host).
    pub fn endpoint(&self) -> String {
        if self.registry == "docker.io" {
            "registry-1.docker.io".to_string()
        } else {
            self.registry.clone()
        }
    }

    /// Digest when pinned, else tag (always present after parsing).
    pub fn manifest_ref(&self) -> String {
        self.digest
            .clone()
            .or_else(|| self.tag.clone())
            .unwrap_or_else(|| "latest".to_string())
    }
}

/// Parse a reference such as `nginx`, `nginx:1.25`, `ghcr.io/org/app@sha256:...`.
pub fn parse_reference(input: &str) -> Result<ImageReference, String> {
    if input.trim().is_empty() {
        return Err("empty image reference".to_string());
    }
    let (name_part, digest) = match input.split_once('@') {
        Some((name, digest)) => {
            if digest.is_empty() {
                return Err(format!("empty digest in reference {input:?}"));
            }
            (name, Some(digest.to_string()))
        }
        None => (input, None),
    };

    let (registry, repo_part) = match name_part.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            (first.to_string(), rest.to_string())
        }
        _ => ("docker.io".to_string(), name_part.to_string()),
    };

    let (repo_no_tag, tag) = match repo_part.rsplit_once(':') {
        Some((repo, tag)) => {
            if tag.is_empty() {
                return Err(format!("empty tag in reference {input:?}"));
            }
            (repo.to_string(), Some(tag.to_string()))
        }
        None => (repo_part, None),
    };

    if repo_no_tag.is_empty() {
        return Err(format!("empty repository in reference {input:?}"));
    }
    let mut repository = repo_no_tag.to_ascii_lowercase();
    if registry == "docker.io" && !repository.contains('/') {
        repository = format!("library/{repository}");
    }

    let tag = match (&tag, &digest) {
        (Some(tag), _) => Some(tag.clone()),
        (None, Some(_)) => None,
        (None, None) => Some("latest".to_string()),
    };

    Ok(ImageReference {
        registry,
        repository,
        tag,
        digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_docker_hub_short_forms() {
        let r = parse_reference("nginx").unwrap();
        assert_eq!(r.registry, "docker.io");
        assert_eq!(r.repository, "library/nginx");
        assert_eq!(r.tag.as_deref(), Some("latest"));
        assert_eq!(r.endpoint(), "registry-1.docker.io");

        let r = parse_reference("nginx:1.25").unwrap();
        assert_eq!(r.repository, "library/nginx");
        assert_eq!(r.tag.as_deref(), Some("1.25"));

        let r = parse_reference("someuser/app").unwrap();
        assert_eq!(r.repository, "someuser/app");
        assert_eq!(r.tag.as_deref(), Some("latest"));
    }

    #[test]
    fn parses_registry_and_digest_forms() {
        let r = parse_reference("ghcr.io/org/app@sha256:abc123").unwrap();
        assert_eq!(r.registry, "ghcr.io");
        assert_eq!(r.repository, "org/app");
        assert_eq!(r.digest.as_deref(), Some("sha256:abc123"));
        assert_eq!(r.tag, None);
        assert_eq!(r.manifest_ref(), "sha256:abc123");

        let r = parse_reference("localhost:5000/my/repo:dev").unwrap();
        assert_eq!(r.registry, "localhost:5000");
        assert_eq!(r.repository, "my/repo");
        assert_eq!(r.tag.as_deref(), Some("dev"));
        assert_eq!(r.endpoint(), "localhost:5000");
    }

    #[test]
    fn rejects_or_normalizes_odd_input() {
        // repository names are lowercase per the distribution spec
        let r = parse_reference("ghcr.io/Org/App:v1").unwrap();
        assert_eq!(r.repository, "org/app", "repository must be lowercased");

        assert!(parse_reference("").is_err());
        assert!(
            parse_reference("ghcr.io/org/app:").is_err(),
            "empty tag must be rejected"
        );
        assert!(
            parse_reference("ghcr.io/").is_err(),
            "empty repository must be rejected"
        );
        let r = parse_reference("ghcr.io/org/app:tag@sha256:abc").unwrap();
        assert_eq!(
            r.digest.as_deref(),
            Some("sha256:abc"),
            "digest wins over tag"
        );
        assert_eq!(r.manifest_ref(), "sha256:abc");
        assert_eq!(r.tag.as_deref(), Some("tag"));
    }
}
