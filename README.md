# `jos-rs` — Official Rust Workspace & Native Engines for `.jos` 2.5

Zero-dependency Rust (`edition = "2021"`, `Apache-2.0`) reference primitives, C-ABI FFI libraries (`rlib`, `cdylib`, `staticlib`), and ecosystem crates for **`.jos` (JSON Operating System)**:

- **RFC 8785 (JCS)** deterministic canonicalization + **FIPS 180-4 SHA-256** (`0` third-party Cargo dependencies).
- **Content-addressed crystal sealing (`art_<sha256>`)** and fail-closed `.jos 2.0` verification (`PSDK1`–`PSDK6`, `6/6` normative conformance vectors).
- **Native ATHENA L2 Judge Engine (`athena-jos`):** Gate `E0` evidence completeness, Stage-1 deterministic grading, `ATH-008` LLM spend cutoff, `ATH-007` router signals, and C ABI.

---

## Workspace Crates (`7/7`)

| Crate | Version | Targets | Purpose |
| :--- | :---: | :--- | :--- |
| [`jos-core`](./jos-core) | `0.1.0` | `rlib` | Zero-dependency RFC 8785 JCS, SHA-256, `seal_atom`, and `verify_atom` (`6/6` vectors) |
| [`jos`](./jos) | `0.1.0` | `rlib`, `cdylib`, `staticlib` | Idiomatic Rust SDK + `extern "C"` FFI (`jos_seal_atom_json`, `jos_verify_atom_json`, `jos_art_id_from_str`) |
| [`athena-jos`](./athena-jos) | `0.1.0` | `rlib`, `cdylib`, `staticlib` | Native ATHENA L2 Judge Engine (`E0`, `ATH-008`, `ATH-007`, `athena_grade_bps` C ABI) |
| [`foxtana`](./foxtana) | `0.1.0` | `rlib` | FOXTANA Paso Cero intention crystallization |
| [`alaia`](./alaia) | `0.1.0` | `rlib` | ALAIA multi-agent Swarm DAG task sealing & verification |
| [`krmen`](./krmen) | `0.1.0` | `rlib` | KRMEN L0–L5 7-device UI target validator & surface sealer |
| [`josfox`](./josfox) | `0.1.0` | `rlib` | JOSFOX Cloud (`vault://<vendor>/api_key`) envelope helpers |

---

## Install & Use in `Cargo.toml`

From **[crates.io](https://crates.io/crates/jos)**:

```sh
cargo add jos athena-jos foxtana alaia krmen josfox
```

```toml
[dependencies]
jos = "0.1.0"
jos-core = "0.1.0"
athena-jos = "0.1.0"
foxtana = "0.1.0"
alaia = "0.1.0"
krmen = "0.1.0"
josfox = "0.1.0"
```

```rust
use jos::{seal_atom, verify_atom};

fn main() -> Result<(), String> {
    let (sealed_jcs, art_id) = seal_atom("polyglot-hello", "Verify cross-language parity");
    assert_eq!(art_id, "art_45ac00c1e435f7374bb364a0aca4eb34bb19ea164b40769b4991e745dbb4bca9");
    assert_eq!(verify_atom(&sealed_jcs)?, art_id);
    Ok(())
}
```

---

## Reproducible Conformance & Benchmark Suite

```sh
cargo test --workspace
cargo run --release -p jos-core --example jcr_bench
```

## Related Official Repositories

- **Umbrella Release & Multi-Arch Benchmarks:** https://github.com/josfox-jos/jos
- **Normative `.jos 2.0` Specification:** https://github.com/josfox-jos/jos-spec
- **Zero-Heap ISO C99 & SwiftPM (`libjos`):** https://github.com/josfox-jos/libjos
- **Go SDKs (`josfox.cloud/jos`):** https://github.com/josfox-jos/jos-go
