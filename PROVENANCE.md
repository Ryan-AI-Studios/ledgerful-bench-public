# Provenance

| Paths | Origin |
| --- | --- |
| `bench/`, `cases/rust-service-cohort.json`, and Python test code under `tests/` | Ledgerful Bench harness, case definitions, and test code. |
| `corpus/rust-service/` | Original synthetic arithmetic service with a dependency-free Cargo manifest, original document and template inputs, and a pinned Ledgerful configuration and diagnostic record. The configuration derives from Ledgerful engine defaults. |
| `tests/fixtures/nextest/` | cargo-nextest 0.9.140 output, arguments, exit status, and version captured from a purpose-built synthetic crate. Windows user and temporary-directory identifiers in the records were replaced with examples. |
| `tests/fixtures/pilot-2026-10-18/` | Reduced selections, inventories, and failing-test names from an earlier run of the same synthetic service. The fixture supports regression tests for the benchmark metrics. |
| `LICENSE` and `COMMERCIAL-EXCEPTION.md` | Copied verbatim from the public Ledgerful v0.2.19 engine release. |

The project license and commercial exception accompany the benchmark and its Ledgerful-derived configuration. [Ledgerful v0.2.19](https://github.com/Ryan-AI-Studios/Ledgerful/tree/v0.2.19)
