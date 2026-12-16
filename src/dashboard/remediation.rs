//! Source-code remediation transforms used by the automated PR remediation bot.
//!
//! The transforms are intentionally conservative: a file is only rewritten when
//! the vulnerable primitive's import is actually present, so the bot never
//! fabricates changes it cannot verify.

use std::ops::Deref;

/// Outcome of attempting to remediate a single file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransformStatus {
    /// The file was rewritten.
    Applied,
    /// The primitive is not one the bot can automate.
    NotSupported,
    /// The file does not contain the vulnerable import, so nothing to do.
    Unchanged,
}

/// Result of transforming a file. Derefs to `str` so callers can inspect the
/// rewritten content directly (e.g. `result.contains("...")`).
#[derive(Debug, Clone)]
pub struct TransformResult {
    pub content: String,
    pub status: TransformStatus,
}

impl Deref for TransformResult {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.content
    }
}

/// Infer a scanner language from a file path extension.
pub fn language_of(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("go") => "go",
        Some("py") => "python",
        Some("rs") => "rust",
        Some("js") | Some("ts") => "javascript",
        Some("java") => "java",
        Some("cpp") | Some("cc") | Some("cxx") | Some("c") => "cpp",
        _ => "go",
    }
}

/// Transform a single file's content for a given primitive.
///
/// Returns `None` when the primitive cannot be automated or the vulnerable
/// import is not present in the file (nothing safe to change).
pub fn transform_file(
    language: &str,
    content: &str,
    primitive: &str,
    _replacement: &str,
    recommended: &str,
) -> Option<TransformResult> {
    match language {
        "go" => transform_go(content, primitive, recommended),
        _ => None,
    }
}

/// Remediate Go crypto imports/calls for a primitive.
fn transform_go(content: &str, primitive: &str, recommended: &str) -> Option<TransformResult> {
    let (import_path, api_prefix) = match primitive {
        p if p.contains("RSA") => ("crypto/rsa", "rsa."),
        p if p.contains("ECDSA") => ("crypto/ecdsa", "ecdsa."),
        _ => return None,
    };

    // Only automate when the vulnerable import is actually present.
    let import_marker = format!(r#"import "{import_path}""#);
    if !content.contains(&import_marker) {
        return None;
    }

    let mut out = content.replace(&import_marker, &format!(r#"import "{recommended}"#));
    let pkg_prefix = recommended.rsplit('/').next().unwrap_or(recommended);
    out = out.replace(api_prefix, &format!("{pkg_prefix}."));

    Some(TransformResult {
        content: out,
        status: TransformStatus::Applied,
    })
}

/// Dashboard-facing entry point: apply a remediation transform to a file's
/// content. Delegates to [`transform_file`].
pub fn apply_remediation(
    language: &str,
    content: &str,
    primitive: &str,
    replacement: &str,
    recommended: &str,
) -> Option<TransformResult> {
    transform_file(language, content, primitive, replacement, recommended)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_rsa_replaces_import_and_call() {
        let content = "package main\n\nimport \"crypto/rsa\"\n\nfunc main() {\n\t_ = rsa.GenerateKey(nil, 2048)\n}\n";
        let result = apply_remediation(
            "go",
            content,
            "RSA-2048",
            "ML-KEM-768 (FIPS 203)",
            "crypto/mlkem",
        );
        let r = result.expect("RSA remediation should be automatable");
        assert!(
            !r.contains("crypto/rsa"),
            "rsa import should be replaced:\n{r:?}"
        );
        assert!(
            !r.contains("rsa.GenerateKey"),
            "rsa.GenerateKey should be replaced:\n{r:?}"
        );
        assert!(
            r.contains("crypto/mlkem"),
            "mlkem import should appear:\n{r:?}"
        );
        assert_eq!(r.status, TransformStatus::Applied);
    }

    #[test]
    fn go_ecdsa_replaces_import() {
        let content = "package main\n\nimport \"crypto/ecdsa\"\n";
        let result = apply_remediation(
            "go",
            content,
            "ECDSA-P256",
            "ML-DSA-65 (FIPS 204)",
            "crypto/ml-dsa",
        );
        let r = result.expect("ECDSA remediation should be automatable");
        assert!(!r.contains("crypto/ecdsa"), "{r:?}");
        assert!(r.contains("crypto/ml-dsa"), "{r:?}");
    }

    #[test]
    fn unknown_primitive_returns_none() {
        let result = apply_remediation("go", "package main\n", "UNKNOWN-ALGO", "nothing", "none");
        assert!(
            result.is_none(),
            "unknown primitive should not be automatable: {result:?}"
        );
    }

    #[test]
    fn file_without_primitive_import_returns_none() {
        let content = "package main\n\nfunc main() {}\n";
        let result = apply_remediation(
            "go",
            content,
            "RSA-2048",
            "ML-KEM-768 (FIPS 203)",
            "crypto/mlkem",
        );
        assert!(result.is_none(), "no rsa import to automate: {result:?}");
    }

    #[test]
    fn language_of_detects_extensions() {
        assert_eq!(language_of("a.go"), "go");
        assert_eq!(language_of("b.py"), "python");
        assert_eq!(language_of("c.rs"), "rust");
        assert_eq!(language_of("d.js"), "javascript");
    }
}
