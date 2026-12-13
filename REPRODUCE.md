# Reproduce the diagnostic cohort

The harness runs eight mutations of the synthetic Rust service across three selection arms. Each arm runs one parent control. For each mutation, cargo-nextest runs the full suite to identify observed failures. The harness checks each arm's predicted selection against those failures and runs a repair control after restoring the source. It also exercises Ledgerful's fast verification for document and template mutations and full verification for the document mutation.

## Prerequisites

Use Python 3.13, Git, a Rust toolchain with Cargo and rustfmt, cargo-nextest 0.9.140, and a runnable Ledgerful executable. With rustup, install rustfmt using `rustup component add rustfmt`. Start from a checkout whose location allows the harness to write under `output/`.

```text
python -m bench reproduce --binary path/to/ledgerful
python -m bench validate output/reproduction/BUNDLE_ID
```

Replace the binary placeholder with a path to your executable. The command uses the supplied path directly. Replace the bundle placeholder with the directory printed by the first command. Work repositories and output are created under `output/`. The validator checks the evidence files listed in `artifact-sha256.json`. The work repositories and configuration copy sit outside that manifest. For sharing, select only the manifest and the evidence files it lists, and review those files for local paths, secrets, and proprietary data. Work and copy repositories contain `.git/config` files that can retain absolute paths; they are not sanitized by the evidence writer and need separate review before sharing. The validator can check for the bundle’s current path, but cannot recover an earlier path after the bundle is moved.

Reproduction uses an exclusive timestamp lock and rejects symlinked or junctioned output ancestors. With `--force`, it checks the existing bundle and keeps it in a sibling backup until the replacement completes. On Windows, rollback preserves an identified failed attempt in a sibling `.TIMESTAMP.failed-*` directory and restores the previous bundle only with a rename that refuses an occupied destination. When ownership or a no-replace rename cannot be established, the harness reports the paths for inspection and preserves the existing directory and backup. On POSIX, failed replacements require operator inspection before restoring a backup. Other bundles and prior build directories are kept. An interrupted process may leave a lock, a partial bundle, or a backup that requires operator inspection.

Inspect `output/reproduction/` for `.TIMESTAMP.lock`, `.TIMESTAMP.backup`, `.TIMESTAMP.failed-*`, and the timestamp directory, including hidden entries. Confirm that the reproduction has stopped before attempting manual recovery. Inspect the backup and failed evidence before moving or removing anything. The harness leaves these files in place for inspection.

## Read the results

A successful reproduction command exits 0 when it creates the bundle. Exit 2 indicates an input or execution error. A forced replacement can also exit 2 after producing evidence if its path checks or backup cleanup fail. Inspect the reported paths before using or removing those files. The validator reports the measured verdict independently of the command that produced the bundle.

| Validator exit | Meaning |
| --- | --- |
| 0 | Audit passed. The cohort verdict is `no-omissions-observed`. |
| 1 | Audit passed. The cohort verdict is `unsafe`. At least one observed failing test was omitted. |
| 2 | The bundle could not be read. |
| 3 | Audit passed. The cohort verdict is `inconclusive`. |
| 4 | The bundle failed an integrity check. |

For exits 0, 1, and 3, the validator prints the verdict, counts of detected and omitted occurrences, historical comparison, and candidate binary digest. The claim limit is `diagnostic-pilot`. The result measures recall over observed test failures in this cohort.

## Historical comparison

The historical pin records engine package 0.2.17 and source commit [f701a39](https://github.com/Ryan-AI-Studios/Ledgerful/commit/f701a39c92c929aa1fbc66683822a0c6671e0e08). The pinned binary SHA-256 is `031d69fdd885a6a32d1d4994f86d85d99f42b42ca71379554dd2c367b5e0dbe0`. The committed pin and test data preserve the recorded observations. Only comments changed in the public configuration. The pin records both the published and original configuration and corpus digests.

The harness runs other builds from the path you supply. A different digest can produce the historical comparison label `repaired-outcome` even if the observed oracle results agree. Use the separately reported `safetyVerdict` and omission counts to interpret the candidate. Exact historical reproduction requires the pinned binary and matching oracle observations. A source checkout alone cannot establish that the resulting binary matches the pinned digest.
