use pqc_guard::scanner::{filter_critical, scan_directory};
use std::fs;

fn tempdir(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("pqc-guard-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn scans_relative_paths_and_sorts_findings() {
    let dir = tempdir("sort");
    fs::create_dir_all(dir.join("sub")).unwrap();
    fs::write(
        dir.join("sub/a.go"),
        "package a\nfunc f(){ rsa.GenerateKey(rand.Reader, 2048) }\n",
    )
    .unwrap();
    fs::write(
        dir.join("b.go"),
        "package b\nfunc f(){ rsa.GenerateKey(rand.Reader, 2048) }\n",
    )
    .unwrap();
    let r = scan_directory(&dir).unwrap();
    assert_eq!(r.files_scanned, 2);
    assert_eq!(r.findings.len(), 2);
    assert_eq!(r.findings[0].file_path, "b.go");
    assert_eq!(r.findings[1].file_path, "sub/a.go");
    let again = scan_directory(&dir).unwrap();
    assert_eq!(r.findings, again.findings);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn skips_huge_binary_and_invalid_utf8_files() {
    let dir = tempdir("skip");
    fs::write(dir.join("huge.go"), "x".repeat(2 * 1024 * 1024)).unwrap();
    fs::write(dir.join("binary.go"), [0xff, 0xfe, 0x00, 0x9f]).unwrap();
    let r = scan_directory(&dir).unwrap();
    assert_eq!(r.files_scanned, 0);
    assert_eq!(r.files_skipped, 2);
    assert_eq!(r.warnings.len(), 2);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn oversized_unknown_file_is_reported_as_skipped() {
    let dir = tempdir("oversized-unknown");
    // Unknown extension + over MAX_FILE_SIZE: must not be silently ignored.
    fs::write(dir.join("blob.dat"), vec![b'a'; 1024 * 1024 + 1]).unwrap();
    let r = scan_directory(&dir).unwrap();
    assert_eq!(r.files_scanned, 0);
    assert_eq!(r.files_skipped, 1);
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("blob.dat") && w.contains("skipped")),
        "{:?}",
        r.warnings
    );
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn sparse_oversized_file_is_skipped_before_read() {
    use pqc_guard::scanner::{ScanLimits, scan_directory_with_limits};
    use std::io::{Seek, SeekFrom, Write};
    let dir = tempdir("sparse");
    let path = dir.join("big.bin");
    let mut f = fs::File::create(&path).unwrap();
    // Sparse: logical size 8MiB, tiny on disk. Must be rejected by size cap/budget, not read.
    f.seek(SeekFrom::Start(8 * 1024 * 1024)).unwrap();
    f.write_all(b"x").unwrap();
    drop(f);
    let limits = ScanLimits {
        max_binary_bytes: 1024,
        max_total_bytes: 1024,
        ..ScanLimits::default()
    };
    let r = scan_directory_with_limits(&dir, limits).unwrap();
    // Should not panic/OOM; file should be skipped or budgeted.
    assert!(
        r.files_scanned == 0,
        "sparse file should not be scanned as source: {:?}",
        r
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn aggregate_byte_budget_is_enforced_under_parallel_source_scan() {
    use pqc_guard::scanner::{ScanLimits, scan_directory_with_limits};
    let dir = tempdir("aggregate-parallel");
    for i in 0..40 {
        fs::write(
            dir.join(format!("f{i}.go")),
            format!("package p\nfunc F{i}() {{ rsa.GenerateKey(rand.Reader, 2048) }}\n"),
        )
        .unwrap();
    }
    let limits = ScanLimits {
        max_total_bytes: 200, // very small
        ..ScanLimits::default()
    };
    let r = scan_directory_with_limits(&dir, limits).unwrap();
    assert!(r.partial, "should hit byte budget: {:?}", r.warnings);
    assert!(
        r.warnings.iter().any(|w| w.contains("byte budget")),
        "{:?}",
        r.warnings
    );
    // No crash; some files may have been scanned before/at limit boundary.
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn size_change_after_discovery_is_bounded_by_open_time_cap() {
    // A file that appears within limits at discovery but is oversized at read time
    // must be rejected by open_regular_within_root (fd metadata check).
    let dir = tempdir("size-change");
    let p = dir.join("grow.go");
    fs::write(&p, "package p\n").unwrap();
    // Inflate after creation to exceed MAX_FILE_SIZE; discovery sees current len but
    // our read path still enforces cap at open time.
    let big = "package p\n// ".to_string() + &"x".repeat(2 * 1024 * 1024);
    fs::write(&p, big).unwrap();
    let r = scan_directory(&dir).unwrap();
    assert_eq!(r.files_scanned, 0);
    assert!(r.files_skipped >= 1);
    assert!(
        r.warnings.iter().any(|w| w.contains("exceeds")),
        "{:?}",
        r.warnings
    );
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn ignores_vendor_directories_and_unsupported_files() {
    let dir = tempdir("vendor");
    fs::create_dir_all(dir.join("node_modules")).unwrap();
    fs::write(
        dir.join("node_modules/x.go"),
        "package x\nfunc f(){ rsa.GenerateKey(rand.Reader, 2048) }\n",
    )
    .unwrap();
    fs::write(dir.join("notes.txt"), "rsa.GenerateKey(rand.Reader, 2048)").unwrap();
    let r = scan_directory(&dir).unwrap();
    assert!(r.findings.is_empty());
    // notes.txt is still read for secret scanning, but the vendored .go file is ignored.
    assert_eq!(r.files_scanned, 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn empty_directory_is_a_valid_empty_report() {
    let dir = tempdir("empty");
    let r = scan_directory(&dir).unwrap();
    assert!(r.findings.is_empty());
    assert_eq!(r.counts.total, 0);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn permission_denied_becomes_a_warning() {
    let uid = std::process::Command::new("id").arg("-u").output().unwrap();
    if String::from_utf8_lossy(&uid.stdout).trim() == "0" {
        return; // root can read anything
    }
    use std::os::unix::fs::PermissionsExt;
    let dir = tempdir("perm");
    let locked = dir.join("locked");
    fs::create_dir_all(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
    let r = scan_directory(&dir).unwrap();
    assert!(!r.warnings.is_empty());
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn critical_filter_drops_moderate_and_recounts() {
    let dir = tempdir("filter");
    fs::write(
        dir.join("a.go"),
        "package a\nfunc f(){ rsa.GenerateKey(rand.Reader, 2048); sha1.Sum(nil) }\n",
    )
    .unwrap();
    let r = scan_directory(&dir).unwrap();
    assert_eq!(r.counts.total, 2);
    let c = filter_critical(&r);
    assert_eq!(c.counts.total, 1);
    assert_eq!(c.counts.critical, 1);
    assert_eq!(c.counts.moderate, 0);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn file_budget_stops_walk_and_marks_partial() {
    use pqc_guard::scanner::{ScanLimits, scan_directory_with_limits};
    let dir = tempdir("budget-files");
    for name in ["a.go", "b.go", "c.go"] {
        fs::write(
            dir.join(name),
            "package a\nfunc f(){ rsa.GenerateKey(rand.Reader, 2048) }\n",
        )
        .unwrap();
    }
    let limits = ScanLimits {
        max_files: 1,
        ..ScanLimits::default()
    };
    let r = scan_directory_with_limits(&dir, limits).unwrap();
    assert!(r.partial, "{:?}", r.warnings);
    assert_eq!(r.files_scanned, 1);
    assert!(r.warnings.iter().any(|w| w.contains("file budget")));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn byte_budget_stops_walk_and_marks_partial() {
    use pqc_guard::scanner::{ScanLimits, scan_directory_with_limits};
    let dir = tempdir("budget-bytes");
    fs::write(dir.join("a.go"), "package a\n".repeat(100)).unwrap();
    fs::write(dir.join("b.go"), "package b\n".repeat(100)).unwrap();
    let limits = ScanLimits {
        max_total_bytes: 50,
        ..ScanLimits::default()
    };
    let r = scan_directory_with_limits(&dir, limits).unwrap();
    assert!(r.partial, "{:?}", r.warnings);
    assert_eq!(r.files_scanned, 0);
    assert!(r.warnings.iter().any(|w| w.contains("byte budget")));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn zero_runtime_budget_marks_partial() {
    use pqc_guard::scanner::{ScanLimits, scan_directory_with_limits};
    let dir = tempdir("budget-runtime");
    fs::write(dir.join("a.go"), "package a\n").unwrap();
    let limits = ScanLimits {
        max_runtime: std::time::Duration::from_secs(0),
        ..ScanLimits::default()
    };
    let r = scan_directory_with_limits(&dir, limits).unwrap();
    assert!(r.partial);
    assert!(r.warnings.iter().any(|w| w.contains("runtime budget")));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn secrets_in_supported_sources_are_detected_alongside_ast_findings() {
    let dir = tempdir("secrets-source");
    fs::write(
        dir.join("a.py"),
        "token = \"ghp_012345678901234567890123456789012345\"\n",
    )
    .unwrap();
    let r = scan_directory(&dir).unwrap();
    assert!(
        r.findings
            .iter()
            .any(|f| f.rule_id == "secret-github-token"),
        "{:?}",
        r.findings
    );
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn symlinked_source_file_is_refused() {
    let dir = tempdir("symlink-source");
    let outside = tempdir("symlink-source-outside");
    fs::write(
        outside.join("secret.py"),
        "token = \"ghp_012345678901234567890123456789012345\"\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.join("secret.py"), dir.join("linked.py")).unwrap();
    let r = scan_directory(&dir).unwrap();
    assert!(
        r.findings
            .iter()
            .all(|f| !f.file_path.contains("linked.py")),
        "symlinked file must not be scanned: {:?} {:?}",
        r.findings,
        r.warnings
    );
    // either skipped as symlink or never traversed; no leak
    fs::remove_dir_all(dir).unwrap();
    fs::remove_dir_all(outside).unwrap();
}

#[cfg(unix)]
#[test]
fn symlink_swap_target_outside_root_is_not_read() {
    // Simulates the post-discovery swap condition: a regular in-root file path is a symlink
    // to an outside file at read time. We model this by scanning a symlinked path directly.
    let root = tempdir("symlink-swap-root");
    let outside = tempdir("symlink-swap-outside");
    fs::write(outside.join("leak.txt"), "aws=AKIAIOSFODNN7EXAMPLE\n").unwrap();
    std::os::unix::fs::symlink(outside.join("leak.txt"), root.join("config.txt")).unwrap();
    let r = scan_directory(&root).unwrap();
    assert!(
        !r.findings
            .iter()
            .any(|f| f.file_path.contains("config.txt")),
        "symlink-to-outside must not be read: {:?} {:?}",
        r.findings,
        r.warnings
    );
    fs::remove_dir_all(root).unwrap();
    fs::remove_dir_all(outside).unwrap();
}

#[cfg(unix)]
#[test]
fn concurrent_symlink_swap_never_leaks_outside_canary() {
    // Race fixture: one thread repeatedly swaps an in-root path between a safe regular file
    // and a symlink to an outside canary, while the main thread scans. The scanner must never
    // read/report the outside canary. (O_NOFOLLOW + fd-rooted open makes the swap lose.)
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread;

    let root = tempdir("race-root");
    let outside = tempdir("race-outside");
    let canary = "AKIAIOSFODNN7EXAMPLE"; // intentional canary; must never leak into findings
    fs::write(outside.join("leak.txt"), format!("aws={canary}\n")).unwrap();
    let target = root.join("target.txt");
    fs::write(&target, "safe=hello\n").unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let target2 = target.clone();
    let outside_file = outside.join("leak.txt");
    let swapper = thread::spawn(move || {
        while !stop2.load(Ordering::Relaxed) {
            let _ = fs::remove_file(&target2);
            let _ = std::os::unix::fs::symlink(&outside_file, &target2);
            let _ = fs::remove_file(&target2);
            let _ = fs::write(&target2, "safe=hello\n");
        }
    });

    for _ in 0..200 {
        let r = scan_directory(&root).unwrap();
        for f in &r.findings {
            let rendered = format!("{:?}", f);
            assert!(
                !rendered.contains(canary),
                "outside canary leaked: {rendered}"
            );
            assert!(
                !f.file_path.contains("leak.txt"),
                "outside path leaked: {rendered}"
            );
        }
        for w in &r.warnings {
            assert!(!w.contains(canary), "outside canary leaked in warning: {w}");
        }
    }

    stop.store(true, Ordering::Relaxed);
    swapper.join().unwrap();
    let _ = fs::remove_file(&target);
    let _ = fs::write(&target, "safe=hello\n");
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&outside);
}
