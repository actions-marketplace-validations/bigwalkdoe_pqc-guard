//! Minimal OCI registry client: image reference parsing and bounded pulls.

use std::path::PathBuf;

/// A parsed container image reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageReference {
    pub registry: String,
    pub repository: String,
    pub tag: Option<String>,
    pub digest: Option<String>,
}

/// Parse a reference such as `nginx`, `nginx:1.25`, `ghcr.io/org/app@sha256:...`.
pub fn parse_reference(input: &str) -> Result<ImageReference, String> {
    Err(format!("not implemented: cannot parse {input:?}"))
}

/// Placeholder kept so the module compiles while the pull client is added.
pub fn placeholder() -> Option<PathBuf> {
    None
}
