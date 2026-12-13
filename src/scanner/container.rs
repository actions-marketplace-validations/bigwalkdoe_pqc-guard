//! Lightweight container (Dockerfile) scanner.
//!
//! Flags base images and RUN instructions that reference classical cryptography
//! tooling so they can be reviewed during a post-quantum migration.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerFinding {
    pub line: usize,
    pub kind: String,
    pub detail: String,
}

const CRYPTO_TOOLS: &[&str] = &[
    "openssl",
    "ssh-keygen",
    "gpg",
    "keytool",
    "certbot",
    "age",
    "mcrypt",
    "rsa",
    "ecdsa",
    "ed25519",
];

const CRYPTO_PACKAGES: &[&str] = &[
    "libssl",
    "openssl-dev",
    "python-cryptography",
    "pycryptodome",
    "nacl",
];
pub fn scan_dockerfile(content: &str) -> Vec<ContainerFinding> {
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        let lower = trimmed.to_lowercase();
        if lower.starts_with("from ") {
            out.push(ContainerFinding {
                line: idx + 1,
                kind: "base-image".to_string(),
                detail: trimmed.to_string(),
            });
            if lower.contains("crypto") || lower.contains("openssl") {
                out.push(ContainerFinding {
                    line: idx + 1,
                    kind: "crypto-base-image".to_string(),
                    detail: trimmed.to_string(),
                });
            }
        }
        if lower.starts_with("run ") {
            for tool in CRYPTO_TOOLS {
                if lower.contains(tool) {
                    out.push(ContainerFinding {
                        line: idx + 1,
                        kind: "crypto-tool".to_string(),
                        detail: format!("{} (references {})", trimmed, tool),
                    });
                }
            }
            for pkg in CRYPTO_PACKAGES {
                if lower.contains(pkg) {
                    out.push(ContainerFinding {
                        line: idx + 1,
                        kind: "crypto-package".to_string(),
                        detail: format!("{} (references {})", trimmed, pkg),
                    });
                }
            }
        }
        if lower.starts_with("copy ")
            && (lower.contains(".pem")
                || lower.contains(".key")
                || lower.contains(".crt")
                || lower.contains(".p12"))
        {
            out.push(ContainerFinding {
                line: idx + 1,
                kind: "key-material".to_string(),
                detail: trimmed.to_string(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_base_image_and_openssl() {
        let df = "FROM ubuntu:22.04\nRUN openssl genrsa -out key.pem 2048\n";
        let findings = scan_dockerfile(df);
        assert!(findings.iter().any(|f| f.kind == "base-image"));
        assert!(findings.iter().any(|f| f.kind == "crypto-tool"));
    }

    #[test]
    fn clean_dockerfile_has_only_base_image() {
        let df = "FROM alpine:3.19\nRUN apk add --no-cache curl\n";
        let findings = scan_dockerfile(df);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, "base-image");
    }

    #[test]
    fn flags_crypto_package_and_key_material() {
        let df = "FROM ubuntu:22.04\nRUN apt-get install -y libssl-dev python-cryptography\nCOPY server.key /app/server.key\n";
        let findings = scan_dockerfile(df);
        assert!(findings.iter().any(|f| f.kind == "crypto-package"));
        assert!(findings.iter().any(|f| f.kind == "key-material"));
    }

    #[test]
    fn flags_crypto_base_image() {
        let df = "FROM openssl:3.0\nRUN echo hi\n";
        let findings = scan_dockerfile(df);
        assert!(findings.iter().any(|f| f.kind == "crypto-base-image"));
    }
}
