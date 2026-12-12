# Ledgerful Bench

Ledgerful Bench measures how many observed test failures a test-selection tool catches. It compares Ledgerful, a changed-files heuristic, and running the entire suite. Each arm uses the same eight mutations of a dependency-free synthetic Rust service.

The historical diagnostic cohort observed 14 failure occurrences across six fault-bearing cases. The pinned Ledgerful run selected tests for six of those occurrences and omitted eight. A failure occurrence counts a failing test once per case, so the same test can contribute more than once. These figures describe the eight-case pilot.

## Run the benchmark

Install Python 3.13, Git, a Rust toolchain with Cargo and rustfmt, and cargo-nextest 0.9.140. Supply a runnable Ledgerful executable from the public engine project. [Ledgerful releases](https://github.com/Ryan-AI-Studios/Ledgerful/releases)

```text
python -m bench selfcheck
python -m bench reproduce --binary path/to/ledgerful
python -m bench validate output/reproduction/BUNDLE_ID
```

The reproduction command prints the bundle path and runs Rust builds and tests in its output directory. Substitute that path for `output/reproduction/BUNDLE_ID`. See [Reproduce the diagnostic cohort](REPRODUCE.md) for the verdicts, historical comparison, and exit codes.

The Python regression suite exercises the harness and recorded nextest transcripts. With pytest installed, run the tests that use recorded inputs and test doubles with `python -m pytest -q -m "not live"`. Tests marked `live` run Cargo or nextest against temporary fixtures.

## Report an issue

Use the repository's Issues tab. Include the Ledgerful and cargo-nextest versions, candidate SHA-256, command, exit code, and a small sanitized example when available. Share only the evidence files listed in `artifact-sha256.json` and the manifest after reviewing them for local paths, secrets, and proprietary data. Work copies and their `.git/config` files are outside the manifest and can contain absolute paths; do not share them without separate review.

## License and provenance

The license and additional permissions are in [LICENSE](LICENSE) and [COMMERCIAL-EXCEPTION.md](COMMERCIAL-EXCEPTION.md). [PROVENANCE.md](PROVENANCE.md) describes the fixtures and their origins. The Ledgerful executable and the toolchain are obtained separately under their own terms.
