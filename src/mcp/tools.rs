use std::path::Path;

use rmcp::{
    ServerHandler, ServiceExt,
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    tool, tool_handler, tool_router,
};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::playbook::lookup;
use crate::scanner::{filter_critical, scan_directory};

/// Request for the `scan_codebase` tool.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct ScanRepoRequest {
    /// Directory to scan, relative to the server's working directory or absolute.
    pub path: String,
    /// `all` (default) or `critical`.
    pub severity: Option<String>,
}

/// Request for the `get_pqc_remediation_recipe` tool.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
pub struct GetRemediationRecipeRequest {
    /// Source language: `go`, `python`, `rust`, `java`, or `cpp`.
    pub language: String,
    /// Detected primitive, for example `RSA`, `ECDSA`, or `TLS`.
    pub primitive: String,
    /// `hybrid` for a transitional rollout or `pure` for post-quantum only.
    pub mode: String,
}

/// Scan a directory and return the report as JSON.
/// Resolve the set of authorized workspace roots. Defaults to the current working directory.
fn authorized_roots() -> Vec<std::path::PathBuf> {
    if let Ok(val) = std::env::var("PQC_GUARD_WORKSPACE_ROOTS") {
        val.split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from)
            .collect()
    } else {
        vec![std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."))]
    }
}

/// Canonicalize and validate that `requested` stays within an authorized root.
fn authorize_path(requested: &str) -> Result<std::path::PathBuf, String> {
    let requested_path = Path::new(requested);
    let canonical = requested_path
        .canonicalize()
        .map_err(|e| format!("invalid path `{requested}`: {e}"))?;
    for root in authorized_roots() {
        if let Ok(root_canonical) = root.canonicalize() {
            if canonical.starts_with(&root_canonical) {
                return Ok(canonical);
            }
        }
    }
    Err(format!(
        "path `{requested}` is outside authorized workspace roots"
    ))
}

pub fn scan_codebase_impl(req: &ScanRepoRequest) -> Result<String, String> {
    let severity = req
        .severity
        .as_deref()
        .unwrap_or("all")
        .to_ascii_lowercase();
    if severity != "all" && severity != "critical" {
        return Err(format!(
            "invalid severity `{severity}`; expected `all` or `critical`"
        ));
    }
    let path = authorize_path(&req.path)?;
    let report = scan_directory(&path).map_err(|error| error.to_string())?;
    let report = if severity == "critical" {
        filter_critical(&report)
    } else {
        report
    };
    // Resource budget: bound result size so a hostile workspace cannot exhaust the client.
    let max_files: usize = std::env::var("PQC_GUARD_MCP_MAX_FILES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000);
    if report.files_scanned > max_files {
        return Err(format!(
            "scan exceeded file budget ({} > {max_files}); narrow the path or raise PQC_GUARD_MCP_MAX_FILES",
            report.files_scanned
        ));
    }
    let out = serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?;
    let max_bytes: usize = std::env::var("PQC_GUARD_MCP_MAX_OUTPUT_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10 * 1024 * 1024);
    if out.len() > max_bytes {
        return Err(format!(
            "scan output exceeded byte budget ({} > {max_bytes}); use severity=critical or narrow the path",
            out.len()
        ));
    }
    Ok(out)
}

/// Return the playbook recipe for a language, primitive, and rollout mode.
pub fn get_recipe_impl(req: &GetRemediationRecipeRequest) -> Result<String, String> {
    lookup(&req.language, &req.primitive, &req.mode).map_err(|error| error.to_string())
}

fn tool_result(result: Result<String, String>) -> CallToolResult {
    match result {
        Ok(text) => CallToolResult::success(vec![ContentBlock::text(text)]),
        Err(message) => CallToolResult::error(vec![ContentBlock::text(message)]),
    }
}

#[derive(Debug, Clone)]
pub struct PqcServer;

impl Default for PqcServer {
    fn default() -> Self {
        Self::new()
    }
}

#[tool_router]
impl PqcServer {
    pub fn new() -> Self {
        Self
    }

    #[tool(
        description = "Scan a directory for quantum-vulnerable cryptography. Returns JSON with \
                       findings, counts, and warnings. Use severity `critical` to exclude \
                       moderate findings."
    )]
    async fn scan_codebase(
        &self,
        Parameters(request): Parameters<ScanRepoRequest>,
    ) -> CallToolResult {
        let outcome = tokio::task::spawn_blocking(move || scan_codebase_impl(&request)).await;
        match outcome {
            Ok(result) => tool_result(result),
            Err(error) => CallToolResult::error(vec![ContentBlock::text(format!(
                "scan task failed: {error}"
            ))]),
        }
    }

    #[tool(
        description = "Get the FIPS 203/204 migration recipe for a detected primitive. Returns \
                       language-specific code for hybrid (transitional dual-stack) or pure \
                       (post-quantum only) deployments."
    )]
    async fn get_pqc_remediation_recipe(
        &self,
        Parameters(request): Parameters<GetRemediationRecipeRequest>,
    ) -> CallToolResult {
        let outcome = tokio::task::spawn_blocking(move || get_recipe_impl(&request)).await;
        match outcome {
            Ok(result) => tool_result(result),
            Err(error) => CallToolResult::error(vec![ContentBlock::text(format!(
                "recipe task failed: {error}"
            ))]),
        }
    }
}

#[tool_handler(
    name = "pqc-guard",
    version = "0.6.0",
    instructions = "Use scan_codebase first to find quantum-vulnerable cryptography, then \
                    get_pqc_remediation_recipe with the reported language and primitive. Re-run \
                    scan_codebase after the migration to confirm the finding is gone."
)]
impl ServerHandler for PqcServer {}

/// Serve the two tools over MCP stdio until the client closes the connection.
pub async fn run_mcp() -> anyhow::Result<()> {
    let service = PqcServer::new().serve(rmcp::transport::stdio()).await?;
    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod boundary_tests {
    use super::*;

    #[test]
    fn absolute_path_outside_workspace_is_rejected() {
        let outside = std::env::temp_dir().join("pqc-guard-outside-test");
        let _ = std::fs::create_dir_all(&outside);
        let req = ScanRepoRequest {
            path: outside.display().to_string(),
            severity: None,
        };
        let err = scan_codebase_impl(&req).unwrap_err();
        assert!(err.contains("outside authorized workspace roots"), "{err}");
    }

    #[test]
    fn traversal_escape_is_rejected() {
        let req = ScanRepoRequest {
            path: "../".into(),
            severity: None,
        };
        assert!(scan_codebase_impl(&req).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_is_rejected() {
        let outside = std::env::temp_dir().join("pqc-guard-symlink-target");
        let _ = std::fs::create_dir_all(&outside);
        let link = std::path::Path::new("tests/fixtures/escape-link");
        let _ = std::fs::remove_file(link);
        std::os::unix::fs::symlink(&outside, link).unwrap();
        let req = ScanRepoRequest {
            path: link.display().to_string(),
            severity: None,
        };
        let result = scan_codebase_impl(&req);
        let _ = std::fs::remove_file(link);
        assert!(result.is_err());
    }
}
