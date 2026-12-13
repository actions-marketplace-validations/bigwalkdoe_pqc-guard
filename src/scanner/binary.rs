use crate::scanner::{CryptoFinding, QuantumRisk};
use std::path::Path;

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

pub fn is_binary(path: &Path) -> bool {
    use std::io::Read;
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if meta.len() as usize > max_binary_bytes() {
        return false;
    }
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

const DEFAULT_MAX_BINARY_BYTES: usize = 50 * 1024 * 1024;

pub fn max_binary_bytes() -> usize {
    std::env::var("PQC_GUARD_MAX_BINARY_BYTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_MAX_BINARY_BYTES)
}

pub fn scan_binary(root: &Path, path: &Path) -> Vec<CryptoFinding> {
    let rel = path
        .strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string();
    let Ok(meta) = std::fs::metadata(path) else {
        return vec![];
    };
    if meta.len() as usize > max_binary_bytes() {
        return vec![];
    }
    let Ok(bytes) = std::fs::read(path) else {
        return vec![];
    };
    // extract printable ASCII runs >= 6
    let mut strings = Vec::new();
    let mut cur = String::new();
    for &b in &bytes {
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
        file_path: rel,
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

fn uuid5(name: &str) -> String {
    use uuid::Uuid;
    Uuid::new_v5(&Uuid::NAMESPACE_URL, name.as_bytes()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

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
    fn oversized_binary_is_skipped() {
        let path = std::env::temp_dir().join("pqc-guard-oversized.bin");
        std::fs::write(&path, vec![0u8; 1024]).unwrap();
        unsafe { std::env::set_var("PQC_GUARD_MAX_BINARY_BYTES", "16") };
        assert!(!is_binary(&path));
        assert!(scan_binary(Path::new("/"), &path).is_empty());
        unsafe { std::env::remove_var("PQC_GUARD_MAX_BINARY_BYTES") };
        let _ = std::fs::remove_file(&path);
    }
}
