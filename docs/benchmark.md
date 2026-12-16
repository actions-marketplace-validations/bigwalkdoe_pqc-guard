# pqc-guard benchmark methodology

The benchmark is reproducible and local. It does **not** claim multi-million-line or
sub-millisecond performance; earlier marketing copy that did so was removed.

## Method

1. Generate a deterministic source tree with `scripts/benchmark.py`:
   - 1,000 Go files, 50 lines each, one RSA keygen per file.
   - Fixed template, no random data.
2. Run `pqc-guard scan <tree> --format json --output <file>` five times under `/usr/bin/time -v`
   to capture peak resident-set size (RSS). The first run is included so cold-start cost is visible.
3. Record wall time with `time.perf_counter`, peak RSS with `/usr/bin/time -v` ("Maximum resident
   set size"), file count, line count and bytes.
4. Record hardware (`platform.platform()`, `platform.processor()`, logical CPU count), scanner
   version (`pqc-guard --version`, sourced from `Cargo.toml`) and corpus parameters.
5. No network calls are made during the scan; scanning is local and deterministic.

## Command

```bash
cargo build --release
python3 scripts/benchmark.py --binary ./target/release/pqc-guard --output docs/benchmark-results.json
```

## Results

Measured on `Linux-7.3.8-300.fc45.x86_64` with 8 logical CPUs, pqc-guard 0.6.1, 1,000 generated
Go files (11,000 lines total):

- median wall time: 0.098 s
- min: 0.096 s, max: 0.104 s (5 runs)
- median peak RSS: 18,368 KiB (~18 MB)
- min: 18,024 KiB, max: 18,872 KiB (5 runs)
- output: `docs/benchmark-results.json`

This is a small-corpus smoke benchmark, not a claim about very large repositories. It exists to
make any future performance or memory statement reproducible.
EOF
echo done