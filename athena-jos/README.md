# `athena-jos` — Native Rust & C ABI L2 Judge Engine for `.jos` (`engines/judge/0.1.1`)

Zero-dependency native implementation of **ATHENA** (`specs/engines/judge/0.1.0/SPEC.md`), built on top of `jos-core`:

- **Gate `E0` (Evidence Completeness):** Verifies `blob_<sha256>`, byte budget, and member completeness before any grading occurs (`evidence_incomplete` / `evidence_over_budget`).
- **Stage 1 (`$0` Deterministic) + `ATH-008` Cutoff:** Computes `efficiency` (`0.25`), `context` (`0.10`), and `intention` (`0.20`); skips Stage 2 LLM calls automatically when `efficiency < 0.50` or `context < 0.30`.
- **Normative Composite & `ATH-007` Router Signal:** Computes `0.45·semantic + 0.25·efficiency + 0.20·intention + 0.10·context` (`A`–`F`) and enforces the 10-sample minimum (`ATH-007`).
- **Universal `extern "C"` ABI:** Embeddable from Rust, C/C++, Swift, Python (`ctypes`), Node.js, Ruby, and .NET.

## License

Apache-2.0
