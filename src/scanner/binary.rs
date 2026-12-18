use crate::scanner::{CryptoFinding, QuantumRisk};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::path::Path;

/// Binary format detected from magic bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryFormat {
    Elf,
    MachO,
    Pe,
    Unknown,
}

/// Basic header information extracted from a binary.
#[derive(Debug, Clone)]
pub struct BinaryInfo {
    pub format: BinaryFormat,
    pub arch: Option<String>,
    pub kind: Option<String>,
    pub entry: Option<u64>,
}

/// Parse binary headers (ELF/Mach-O/PE) and extract basic info.
pub fn parse_headers(bytes: &[u8]) -> Result<BinaryInfo, String> {
    match detect_format(bytes) {
        BinaryFormat::Elf => {
            let elf = goblin::elf::Elf::parse(bytes).map_err(|e| format!("ELF parse: {e}"))?;
            Ok(BinaryInfo {
                format: BinaryFormat::Elf,
                arch: Some(format!("{:?}", elf.header.e_machine)),
                kind: Some(format!("{:?}", elf.header.e_type)),
                entry: Some(elf.header.e_entry),
            })
        }
        BinaryFormat::MachO => {
            let macho =
                goblin::mach::MachO::parse(bytes, 0).map_err(|e| format!("Mach-O parse: {e}"))?;
            Ok(BinaryInfo {
                format: BinaryFormat::MachO,
                arch: Some(format!("{:?}", macho.header.cputype)),
                kind: Some(format!("{:?}", macho.header.filetype)),
                entry: Some(macho.entry),
            })
        }
        BinaryFormat::Pe => {
            let pe = goblin::pe::PE::parse(bytes).map_err(|e| format!("PE parse: {e}"))?;
            Ok(BinaryInfo {
                format: BinaryFormat::Pe,
                arch: Some(format!("{:?}", pe.header.coff_header.machine)),
                kind: Some(format!("{:?}", pe.header.coff_header.characteristics)),
                entry: Some(pe.entry as u64),
            })
        }
        BinaryFormat::Unknown => Err("Unknown binary format".to_string()),
    }
}

/// Detect binary format from magic bytes.
pub fn detect_format(bytes: &[u8]) -> BinaryFormat {
    if bytes.len() >= 4
        && bytes[0] == 0x7f
        && bytes[1] == b'E'
        && bytes[2] == b'L'
        && bytes[3] == b'F'
    {
        BinaryFormat::Elf
    } else if bytes.len() >= 4
        && ((bytes[0] == 0xfe && bytes[1] == 0xed && bytes[2] == 0xfa && bytes[3] == 0xce)
            || (bytes[0] == 0xce && bytes[1] == 0xfa && bytes[2] == 0xed && bytes[3] == 0xfe)
            || (bytes[0] == 0xfe && bytes[1] == 0xed && bytes[2] == 0xfa && bytes[3] == 0xcf)
            || (bytes[0] == 0xcf && bytes[1] == 0xfa && bytes[2] == 0xed && bytes[3] == 0xfe)
            || (bytes[0] == 0xca && bytes[1] == 0xfe && bytes[2] == 0xba && bytes[3] == 0xbe)
            || (bytes[0] == 0xbe && bytes[1] == 0xba && bytes[2] == 0xfe && bytes[3] == 0xca))
    {
        BinaryFormat::MachO
    } else if bytes.starts_with(b"MZ") {
        BinaryFormat::Pe
    } else {
        BinaryFormat::Unknown
    }
}

const CRYPTO_MARKERS: &[&str] = &[
    "libcrypto",
    "libssl",
    "libring",
    "liboqs",
    "libgcrypt",
    "libgnutls",
    "RSA_",
    "ECDSA_",
    "EVP_PKEY",
];

const CRYPTO_SYMBOL_KEYWORDS: &[&str] = &[
    "RSA_", "ECDSA_", "DSA_", "DH_", "EVP_PKEY", "EC_KEY", "ECDH_", "AES_", "ChaCha20", "CHACHA",
    "SHA256", "SHA384", "SHA512", "SHA1_", "MD5_", "PBKDF2", "HKDF", "BLAKE2",
];

const CRYPTO_LIB_MARKERS: &[&str] = &[
    "libcrypto",
    "libssl",
    "libring",
    "liboqs",
    "libgcrypt",
    "libgnutls",
    "libwolfssl",
    "libmbedcrypto",
    "libnss3",
    "libsodium",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CryptoKind {
    Asymmetric,
    Symmetric,
    Hash,
    Kdf,
    Library,
}

#[derive(Debug, Clone)]
pub struct Primitive {
    pub name: String,
    pub kind: CryptoKind,
    pub link: Option<String>, // "dynamic" | "static" | "unknown"
}

/// A single dependency-graph finding connecting a crypto primitive to its linked library.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyGraphFinding {
    pub id: String,
    pub fingerprint: String,
    pub rule_id: String,
    pub file_path: String,
    pub primitive: String, // e.g. "RSA", "AES", "SHA"
    pub kind: CryptoKind,
    pub link: Option<String>, // "dynamic", "static", "unknown"
    pub linked_lib: String,   // the library name (e.g. "libcrypto.so.3")
    pub risk: QuantumRisk,
    pub code_snippet: String,
}

/// Extract crypto-related symbol names from an ELF.
pub fn extract_crypto_symbols_elf(elf: &goblin::elf::Elf) -> Vec<String> {
    let mut out = Vec::new();
    for sym in elf.dynsyms.iter().chain(elf.syms.iter()) {
        if sym.st_name == 0 {
            continue;
        }
        // try dynstrtab then strtab
        let name = elf
            .dynstrtab
            .get_at(sym.st_name)
            .or_else(|| elf.strtab.get_at(sym.st_name));
        if let Some(name) = name {
            if CRYPTO_SYMBOL_KEYWORDS.iter().any(|k| name.contains(k)) {
                out.push(name.to_string());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Extract dynamic library dependencies (DT_NEEDED) from an ELF.
pub fn extract_dynamic_deps_elf(elf: &goblin::elf::Elf) -> Vec<String> {
    let mut out: Vec<String> = elf.libraries.iter().map(|s| s.to_string()).collect();
    out.sort();
    out.dedup();
    out
}

/// Extract crypto-related imports and linked libs from a PE.
pub fn extract_crypto_symbols_pe(pe: &goblin::pe::PE) -> Vec<String> {
    let mut out = Vec::new();
    for imp in &pe.imports {
        let name = imp.name.as_ref();
        if CRYPTO_SYMBOL_KEYWORDS.iter().any(|k| name.contains(k)) {
            out.push(name.to_string());
        }
    }
    out.sort();
    out.dedup();
    out
}

pub fn extract_dynamic_deps_pe(pe: &goblin::pe::PE) -> Vec<String> {
    let mut out: Vec<String> = pe.libraries.iter().map(|s| s.to_string()).collect();
    out.sort();
    out.dedup();
    out
}

/// Extract crypto-related symbols/imports and libs from a Mach-O.
pub fn extract_crypto_symbols_macho(macho: &goblin::mach::MachO) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(imports) = macho.imports() {
        for imp in imports {
            let name = imp.name;
            if CRYPTO_SYMBOL_KEYWORDS.iter().any(|k| name.contains(k)) {
                out.push(name.to_string());
            }
        }
    }
    // also scan symbols
    if let Some(syms) = macho.symbols.as_ref() {
        for (name, _n) in syms.iter().flatten() {
            if CRYPTO_SYMBOL_KEYWORDS.iter().any(|k| name.contains(k)) {
                out.push(name.to_string());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

pub fn extract_dynamic_deps_macho(macho: &goblin::mach::MachO) -> Vec<String> {
    let mut out: Vec<String> = macho.libs.iter().map(|s| s.to_string()).collect();
    out.sort();
    out.dedup();
    out
}

/// Classify crypto primitives from symbols and dependency names.
pub fn classify_primitives(symbols: &[String], deps: &[String]) -> Vec<Primitive> {
    let mut prims: Vec<Primitive> = Vec::new();
    let has_dynamic_crypto_lib = deps.iter().any(|d| {
        CRYPTO_LIB_MARKERS
            .iter()
            .any(|m| d.to_lowercase().contains(&m.to_lowercase()))
    });
    let link_for = |_sym: &str| -> Option<String> {
        // If symbol appears and a crypto lib is dynamically linked, assume dynamic; otherwise unknown/static.
        if has_dynamic_crypto_lib {
            Some("dynamic".to_string())
        } else {
            Some("unknown".to_string())
        }
    };

    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let push = |prims: &mut Vec<Primitive>,
                seen: &mut std::collections::BTreeSet<String>,
                name: &str,
                kind: CryptoKind,
                link: Option<String>| {
        let key = name.to_string();
        if seen.insert(key.clone()) {
            prims.push(Primitive {
                name: key,
                kind,
                link,
            });
        }
    };

    let sym_has = |needle: &str| symbols.iter().any(|s| s.contains(needle));
    let sym_has_any = |needles: &[&str]| {
        symbols
            .iter()
            .any(|s| needles.iter().any(|n| s.contains(n)))
    };

    if sym_has("RSA_") || sym_has("EVP_PKEY_RSA") {
        push(
            &mut prims,
            &mut seen,
            "RSA",
            CryptoKind::Asymmetric,
            link_for("RSA"),
        );
    }
    if sym_has("ECDSA_") || sym_has("ECDH_") || sym_has("EC_KEY") {
        push(
            &mut prims,
            &mut seen,
            "ECDSA/ECDH",
            CryptoKind::Asymmetric,
            link_for("ECDSA"),
        );
    }
    if sym_has("DSA_") {
        push(
            &mut prims,
            &mut seen,
            "DSA",
            CryptoKind::Asymmetric,
            link_for("DSA"),
        );
    }
    if sym_has("DH_") && !sym_has("ECDH_") {
        push(
            &mut prims,
            &mut seen,
            "DH",
            CryptoKind::Asymmetric,
            link_for("DH"),
        );
    }
    if sym_has("AES_") {
        push(
            &mut prims,
            &mut seen,
            "AES",
            CryptoKind::Symmetric,
            link_for("AES"),
        );
    }
    if sym_has_any(&["ChaCha20", "CHACHA"]) {
        push(
            &mut prims,
            &mut seen,
            "ChaCha20",
            CryptoKind::Symmetric,
            link_for("CHACHA"),
        );
    }
    if sym_has_any(&["SHA256", "SHA384", "SHA512", "SHA1_"]) {
        push(
            &mut prims,
            &mut seen,
            "SHA",
            CryptoKind::Hash,
            link_for("SHA"),
        );
    }
    if sym_has("MD5_") {
        push(
            &mut prims,
            &mut seen,
            "MD5",
            CryptoKind::Hash,
            link_for("MD5"),
        );
    }
    if sym_has("PBKDF2") {
        push(
            &mut prims,
            &mut seen,
            "PBKDF2",
            CryptoKind::Kdf,
            link_for("PBKDF2"),
        );
    }
    if sym_has("HKDF") {
        push(
            &mut prims,
            &mut seen,
            "HKDF",
            CryptoKind::Kdf,
            link_for("HKDF"),
        );
    }

    // If no primitive symbols but crypto libs are linked, emit library-only markers
    if prims.is_empty() {
        for dep in deps {
            let lower = dep.to_lowercase();
            for marker in CRYPTO_LIB_MARKERS {
                if lower.contains(&marker.to_lowercase()) {
                    push(
                        &mut prims,
                        &mut seen,
                        marker,
                        CryptoKind::Library,
                        Some("dynamic".to_string()),
                    );
                }
            }
        }
    }
    prims
}

/// Build findings from classified primitives and deps.
pub fn build_findings(
    rel: &str,
    primitives: &[Primitive],
    deps: &[String],
    arch: Option<&str>,
) -> Vec<CryptoFinding> {
    if primitives.is_empty() {
        return vec![];
    }
    let crypto_deps: Vec<String> = deps
        .iter()
        .filter(|d| {
            CRYPTO_LIB_MARKERS
                .iter()
                .any(|m| d.to_lowercase().contains(&m.to_lowercase()))
        })
        .cloned()
        .collect();
    let dep_str = if crypto_deps.is_empty() {
        "none".to_string()
    } else {
        crypto_deps.join(",")
    };
    let arch_str = arch.unwrap_or("unknown");

    primitives
        .iter()
        .map(|p| {
            let risk = match p.kind {
                CryptoKind::Library => QuantumRisk::Moderate,
                _ => QuantumRisk::Critical,
            };
            let link = p.link.clone().unwrap_or_else(|| "unknown".to_string());
            let primitive = format!("BIN-{}", p.name);
            let fingerprint = uuid5(&format!("{rel}binary:{primitive}:{link}:{dep_str}"));
            let id = uuid5(&format!("{fingerprint}1"));
            let snippet = format!(
                "primitive={}, kind={:?}, link={}, deps={}, arch={}",
                p.name, p.kind, link, dep_str, arch_str
            );
            CryptoFinding {
                id,
                fingerprint,
                rule_id: "pqc-binary-crypto".to_string(),
                file_path: rel.to_string(),
                line_start: 1,
                line_end: 1,
                language: "binary".to_string(),
                primitive,
                bits: None,
                curve: None,
                risk,
                code_snippet: snippet,
                nist_replacement: "Inspect linked crypto libraries for PQC readiness".to_string(),
                recommended_crate_or_pkg: "openssl / ring / liboqs".to_string(),
            }
        })
        .collect()
}

/// Build dependency-graph findings connecting crypto primitives to their linked libraries.
pub fn build_dependency_graph(
    rel: &str,
    primitives: &[Primitive],
    deps: &[String],
) -> Vec<DependencyGraphFinding> {
    let mut out: Vec<DependencyGraphFinding> = Vec::new();

    let crypto_deps: Vec<String> = deps
        .iter()
        .filter(|d| {
            CRYPTO_LIB_MARKERS
                .iter()
                .any(|m| d.to_lowercase().contains(&m.to_lowercase()))
        })
        .cloned()
        .collect();

    let dep_str = if crypto_deps.is_empty() {
        "none".to_string()
    } else {
        crypto_deps.join(",")
    };

    for p in primitives {
        let risk = match p.kind {
            CryptoKind::Library => QuantumRisk::Moderate,
            _ => QuantumRisk::Critical,
        };
        let link = p.link.clone().unwrap_or_else(|| "unknown".to_string());
        let linked_lib = if !crypto_deps.is_empty() {
            crypto_deps[0].clone()
        } else {
            // If no crypto deps found, look for any lib marker
            "unknown".to_string()
        };
        let primitive = format!("BIN-{}", p.name);
        let fingerprint = uuid5(&format!("{rel}graph:{primitive}:{link}:{dep_str}"));
        let id = uuid5(&format!("{fingerprint}1"));
        let snippet = format!(
            "primitive={}, kind={:?}, link={}, deps={}",
            p.name, p.kind, link, dep_str
        );

        out.push(DependencyGraphFinding {
            id,
            fingerprint,
            rule_id: "pqc-binary-dependency-graph".to_string(),
            file_path: rel.to_string(),
            primitive: p.name.clone(),
            kind: p.kind,
            link: Some(link),
            linked_lib,
            risk,
            code_snippet: snippet,
        });
    }
    out
}

pub fn is_binary(path: &Path) -> bool {
    use std::io::Read;
    // Only the 4-byte magic header is inspected. The expensive size check is applied later,
    // before any allocation, so an oversized file is still classified and reported as skipped.
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    let mut bytes = [0u8; 4];
    if file.read_exact(&mut bytes).is_err() {
        return false;
    }
    // ELF, Mach-O, PE magic
    (bytes[0] == 0x7f && bytes[1] == b'E' && bytes[2] == b'L' && bytes[3] == b'F')
        || (bytes[0] == 0xfe && bytes[1] == 0xed && bytes[2] == 0xfa)
        || (bytes[0] == b'M' && bytes[1] == b'Z')
}

pub const DEFAULT_MAX_BINARY_BYTES: usize = 50 * 1024 * 1024;

pub fn max_binary_bytes() -> usize {
    std::env::var("PQC_GUARD_MAX_BINARY_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_MAX_BINARY_BYTES)
}

fn extract_printable_strings(bytes: &[u8]) -> Vec<String> {
    let mut strings = Vec::new();
    let mut cur = String::new();
    for &b in bytes {
        if (32..=126).contains(&b) {
            cur.push(b as char);
        } else {
            if cur.len() >= 6 {
                strings.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        }
    }
    if cur.len() >= 6 {
        strings.push(cur);
    }
    strings
}

fn fallback_string_scan(rel: &str, strings: &[String]) -> Vec<CryptoFinding> {
    let mut found_markers: Vec<&str> = Vec::new();
    for m in CRYPTO_MARKERS {
        if strings.iter().any(|s| s.contains(m)) {
            found_markers.push(m);
        }
    }
    if found_markers.is_empty() {
        return vec![];
    }
    let primitive = format!("BIN-{}", found_markers.join(","));
    let fingerprint = uuid5(&format!("{rel}\x1fbinary:{primitive}"));
    let id = uuid5(&format!("{fingerprint}\x1f1"));
    vec![CryptoFinding {
        id,
        fingerprint,
        rule_id: "pqc-binary-crypto".to_string(),
        file_path: rel.to_string(),
        line_start: 1,
        line_end: 1,
        language: "binary".to_string(),
        primitive,
        bits: None,
        curve: None,
        risk: QuantumRisk::Moderate,
        code_snippet: found_markers.join(", "),
        nist_replacement: "Inspect linked crypto libraries for PQC readiness".to_string(),
        recommended_crate_or_pkg: "openssl / ring / liboqs".to_string(),
    }]
}

pub fn scan_binary(root: &Path, path: &Path, max_bytes: u64) -> Result<Vec<CryptoFinding>, String> {
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string();
    let (file, _canonical, len) = super::open_regular_within_root(root, path, max_bytes)?;
    let mut bytes = Vec::with_capacity(len.min(max_bytes) as usize);
    file.take(max_bytes)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;

    // Try structured parse (ELF/Mach-O/PE) for richer findings.
    let structured = (|| -> Option<Vec<CryptoFinding>> {
        match detect_format(&bytes) {
            BinaryFormat::Elf => {
                let elf = goblin::elf::Elf::parse(&bytes).ok()?;
                let symbols = extract_crypto_symbols_elf(&elf);
                let deps = extract_dynamic_deps_elf(&elf);
                let arch = Some(format!("{:?}", elf.header.e_machine));
                let prims = classify_primitives(&symbols, &deps);
                if prims.is_empty() {
                    // Also consider string markers for crypto libs not in symtab but present
                    let strings = extract_printable_strings(&bytes);
                    let mut found: Vec<&str> = Vec::new();
                    for m in CRYPTO_MARKERS {
                        if strings.iter().any(|s| s.contains(m)) {
                            found.push(m);
                        }
                    }
                    if found.is_empty() {
                        return Some(vec![]);
                    }
                    // fall back to string findings but mark as structured-parsed (no primitive symbols)
                    return None; // let fallback handle to preserve exact behavior
                }
                Some(build_findings(&rel, &prims, &deps, arch.as_deref()))
            }
            BinaryFormat::MachO => {
                let macho = goblin::mach::MachO::parse(&bytes, 0).ok()?;
                let symbols = extract_crypto_symbols_macho(&macho);
                let deps = extract_dynamic_deps_macho(&macho);
                let arch = Some(format!("{:?}", macho.header.cputype));
                let prims = classify_primitives(&symbols, &deps);
                if prims.is_empty() {
                    return None;
                }
                Some(build_findings(&rel, &prims, &deps, arch.as_deref()))
            }
            BinaryFormat::Pe => {
                let pe = goblin::pe::PE::parse(&bytes).ok()?;
                let symbols = extract_crypto_symbols_pe(&pe);
                let deps = extract_dynamic_deps_pe(&pe);
                let arch = Some(format!("{:?}", pe.header.coff_header.machine));
                let prims = classify_primitives(&symbols, &deps);
                if prims.is_empty() {
                    return None;
                }
                Some(build_findings(&rel, &prims, &deps, arch.as_deref()))
            }
            BinaryFormat::Unknown => None,
        }
    })();

    if let Some(findings) = structured {
        return Ok(findings);
    }

    // Fallback: string-marker heuristic (original behavior)
    let strings = extract_printable_strings(&bytes);
    Ok(fallback_string_scan(&rel, &strings))
}

/// Like `scan_binary`, but also returns dependency-graph findings that connect
/// detected crypto primitives to their linked libraries.
pub fn scan_binary_with_graph(
    root: &Path,
    path: &Path,
    max_bytes: u64,
) -> Result<(Vec<CryptoFinding>, Vec<DependencyGraphFinding>), String> {
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string();
    let (file, _canonical, len) = super::open_regular_within_root(root, path, max_bytes)?;
    let mut bytes = Vec::with_capacity(len.min(max_bytes) as usize);
    file.take(max_bytes)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;

    // Try structured parse (ELF/Mach-O/PE) for richer findings.
    let structured = (|| -> Option<(Vec<CryptoFinding>, Vec<DependencyGraphFinding>)> {
        match detect_format(&bytes) {
            BinaryFormat::Elf => {
                let elf = goblin::elf::Elf::parse(&bytes).ok()?;
                let symbols = extract_crypto_symbols_elf(&elf);
                let deps = extract_dynamic_deps_elf(&elf);
                let arch = Some(format!("{:?}", elf.header.e_machine));
                let prims = classify_primitives(&symbols, &deps);
                if prims.is_empty() {
                    return None;
                }
                let crypto = build_findings(&rel, &prims, &deps, arch.as_deref());
                let graph = build_dependency_graph(&rel, &prims, &deps);
                Some((crypto, graph))
            }
            BinaryFormat::MachO => {
                let macho = goblin::mach::MachO::parse(&bytes, 0).ok()?;
                let symbols = extract_crypto_symbols_macho(&macho);
                let deps = extract_dynamic_deps_macho(&macho);
                let arch = Some(format!("{:?}", macho.header.cputype));
                let prims = classify_primitives(&symbols, &deps);
                if prims.is_empty() {
                    return None;
                }
                let crypto = build_findings(&rel, &prims, &deps, arch.as_deref());
                let graph = build_dependency_graph(&rel, &prims, &deps);
                Some((crypto, graph))
            }
            BinaryFormat::Pe => {
                let pe = goblin::pe::PE::parse(&bytes).ok()?;
                let symbols = extract_crypto_symbols_pe(&pe);
                let deps = extract_dynamic_deps_pe(&pe);
                let arch = Some(format!("{:?}", pe.header.coff_header.machine));
                let prims = classify_primitives(&symbols, &deps);
                if prims.is_empty() {
                    return None;
                }
                let crypto = build_findings(&rel, &prims, &deps, arch.as_deref());
                let graph = build_dependency_graph(&rel, &prims, &deps);
                Some((crypto, graph))
            }
            BinaryFormat::Unknown => None,
        }
    })();

    if let Some((crypto, graph)) = structured {
        return Ok((crypto, graph));
    }

    // Fallback: string-marker heuristic (original behavior)
    let strings = extract_printable_strings(&bytes);
    let crypto = fallback_string_scan(&rel, &strings);
    // For fallback, we don't have structured deps; emit empty graph
    Ok((crypto, Vec::new()))
}

fn uuid5(name: &str) -> String {
    use uuid::Uuid;
    Uuid::new_v5(&Uuid::NAMESPACE_URL, name.as_bytes()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn classifies_rsa_import_as_critical_dynamic() {
        let prims = classify_primitives(
            &["RSA_public_encrypt".to_string()],
            &["libcrypto.so.3".to_string()],
        );
        assert_eq!(prims.len(), 1);
        assert_eq!(prims[0].name, "RSA");
        assert_eq!(prims[0].kind, CryptoKind::Asymmetric);
        assert_eq!(prims[0].link.as_deref(), Some("dynamic"));
        let findings = build_findings(
            "a.out",
            &prims,
            &["libcrypto.so.3".to_string()],
            Some("x86_64"),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].risk, QuantumRisk::Critical);
        assert!(findings[0].primitive.contains("RSA"));
        assert!(findings[0].code_snippet.contains("libcrypto.so.3"));
    }

    #[test]
    fn lib_only_dep_is_moderate() {
        let prims = classify_primitives(&[], &["libcrypto.so.3".to_string()]);
        assert!(!prims.is_empty());
        let findings = build_findings(
            "a.out",
            &prims,
            &["libcrypto.so.3".to_string()],
            Some("x86_64"),
        );
        assert!(findings.iter().all(|f| f.risk == QuantumRisk::Moderate));
    }

    #[test]
    fn detects_elf_mach_o_pe_formats() {
        assert_eq!(detect_format(&[0x7f, b'E', b'L', b'F']), BinaryFormat::Elf);
        assert_eq!(
            detect_format(&[0xfe, 0xed, 0xfa, 0xce]),
            BinaryFormat::MachO
        );
        assert_eq!(
            detect_format(&[0xcf, 0xfa, 0xed, 0xfe]),
            BinaryFormat::MachO
        );
        assert_eq!(detect_format(b"MZ"), BinaryFormat::Pe);
        assert_eq!(detect_format(&[0, 0, 0, 0]), BinaryFormat::Unknown);
    }

    /// Build a minimal ELF64 header (no sections/segments) for testing.
    fn minimal_elf64_header() -> Vec<u8> {
        let mut v = Vec::new();
        // e_ident: \x7fELF + class=2(64) + data=1(LSB) + version=1 + osabi=0 + pad
        v.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        // e_type = ET_EXEC (2)
        v.extend_from_slice(&2u16.to_le_bytes());
        // e_machine = EM_X86_64 (62)
        v.extend_from_slice(&62u16.to_le_bytes());
        // e_version = 1
        v.extend_from_slice(&1u32.to_le_bytes());
        // e_entry = 0x401000
        v.extend_from_slice(&0x401000u64.to_le_bytes());
        // e_phoff = 64 (right after header)
        v.extend_from_slice(&64u64.to_le_bytes());
        // e_shoff = 0
        v.extend_from_slice(&0u64.to_le_bytes());
        // e_flags = 0
        v.extend_from_slice(&0u32.to_le_bytes());
        // e_ehsize = 64
        v.extend_from_slice(&64u16.to_le_bytes());
        // e_phentsize = 56, e_phnum = 0
        v.extend_from_slice(&56u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        // e_shentsize = 64, e_shnum = 0, e_shstrndx = 0
        v.extend_from_slice(&64u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes());
        v
    }

    #[test]
    fn parses_elf64_header() {
        let bytes = minimal_elf64_header();
        assert_eq!(detect_format(&bytes), BinaryFormat::Elf);
        let info = parse_headers(&bytes).expect("should parse minimal ELF64 header");
        assert_eq!(info.format, BinaryFormat::Elf);
        assert_eq!(info.entry, Some(0x401000));
        assert!(info.arch.is_some());
        assert!(info.kind.is_some());
    }

    #[test]
    fn parse_headers_unknown_format_fails() {
        let err = parse_headers(&[0, 0, 0, 0]).unwrap_err();
        assert!(err.contains("Unknown"));
    }

    #[test]
    fn detects_elf_magic_without_reading_whole_file() {
        let path = std::env::temp_dir().join("pqc-guard-elf-magic.bin");
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(&[0x7f, b'E', b'L', b'F', 0, 0, 0, 0]).unwrap();
        drop(f);
        assert!(is_binary(&path));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn oversized_binary_is_classified_but_not_scanned() {
        let path = std::env::temp_dir().join("pqc-guard-oversized.bin");
        let mut data = vec![0u8; 1024];
        data[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        std::fs::write(&path, data).unwrap();
        assert!(is_binary(&path));
        let error = scan_binary(Path::new("/"), &path, 16).unwrap_err();
        assert!(error.contains("exceeds 16 byte limit"), "{error}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn bounded_read_finds_markers_without_slurping_beyond_cap() {
        let path = std::env::temp_dir().join("pqc-guard-bounded.bin");
        let mut data = vec![0x7f, b'E', b'L', b'F', 0];
        data.extend_from_slice(b"libcrypto\0");
        data.extend(std::iter::repeat_n(b'A', 1024));
        std::fs::write(&path, data).unwrap();
        let findings = scan_binary(Path::new("/"), &path, 2048).unwrap();
        assert_eq!(findings.len(), 1);
        assert!(findings[0].primitive.contains("libcrypto"));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn dependency_graph_rsa_dynamic() {
        let prims = vec![Primitive {
            name: "RSA".to_string(),
            kind: CryptoKind::Asymmetric,
            link: Some("dynamic".to_string()),
        }];
        let deps = vec!["libcrypto.so.3".to_string()];
        let graph = build_dependency_graph("test_binary", &prims, &deps);
        assert_eq!(graph.len(), 1);
        assert_eq!(graph[0].primitive, "RSA");
        assert_eq!(graph[0].linked_lib, "libcrypto.so.3");
        assert_eq!(graph[0].link, Some("dynamic".to_string()));
        assert_eq!(graph[0].risk, QuantumRisk::Critical);
    }

    #[test]
    fn dependency_graph_rsa_static() {
        let prims = vec![Primitive {
            name: "RSA".to_string(),
            kind: CryptoKind::Asymmetric,
            link: Some("static".to_string()),
        }];
        let deps = vec!["libcrypto.so.3".to_string()];
        let graph = build_dependency_graph("test_binary", &prims, &deps);
        assert_eq!(graph.len(), 1);
        assert_eq!(graph[0].primitive, "RSA");
        assert_eq!(graph[0].linked_lib, "libcrypto.so.3");
        assert_eq!(graph[0].link, Some("static".to_string()));
        assert_eq!(graph[0].risk, QuantumRisk::Critical);
    }

    #[test]
    fn dependency_graph_library_only() {
        let prims = vec![Primitive {
            name: "libcrypto".to_string(),
            kind: CryptoKind::Library,
            link: Some("dynamic".to_string()),
        }];
        let deps = vec!["libcrypto.so.3".to_string()];
        let graph = build_dependency_graph("test_binary", &prims, &deps);
        assert_eq!(graph.len(), 1);
        assert_eq!(graph[0].primitive, "libcrypto");
        assert_eq!(graph[0].kind, CryptoKind::Library);
        assert_eq!(graph[0].link, Some("dynamic".to_string()));
        assert_eq!(graph[0].risk, QuantumRisk::Moderate);
    }

    #[test]
    fn dependency_graph_no_primitives_no_deps() {
        let prims = vec![];
        let deps = vec![];
        let graph = build_dependency_graph("test_binary", &prims, &deps);
        assert!(graph.is_empty());
    }

    #[test]
    fn scan_binary_with_graph_elf_rsa() {
        let path = std::env::temp_dir().join("pqc-guard-graph-test.bin");
        // Build a minimal ELF64 header (same as parses_elf64_header test)
        let elf = minimal_elf64_header();
        // Add some extra data that might trigger the graph logic
        // Note: this minimal ELF won't have symbol tables, so graph may be empty
        // The integration test in tests/binary.rs tests with a real compiled binary
        std::fs::write(&path, &elf).unwrap();
        let (crypto, graph) = scan_binary_with_graph(Path::new("/"), &path, u64::MAX).unwrap();
        // Minimal ELF has no symbol table, so no crypto primitives detected
        // but function should not panic
        let _ = crypto; // may be empty
        let _ = graph; // may be empty
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn scan_binary_with_graph_fallback() {
        let path = std::env::temp_dir().join("pqc-guard-graph-fallback.bin");
        let data = [
            0x7f, b'E', b'L', b'F', 0, 0, 0, 0, b'l', b'i', b'b', b'c', b'r', b'y', b'p', b't',
            b'o',
        ];
        std::fs::write(&path, data).unwrap();
        let (crypto, graph) = scan_binary_with_graph(Path::new("/"), &path, u64::MAX).unwrap();
        assert!(!crypto.is_empty());
        // Fallback graph should be empty (no structured parsing)
        assert!(
            graph.is_empty(),
            "fallback should produce empty graph, got {:#?}",
            graph
        );
        let _ = std::fs::remove_file(&path);
    }
}
