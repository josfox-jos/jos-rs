# `jos-core` — Zero-Dependency Rust Primitives for `.jos` (`v2.5.0`)

Official zero-dependency Rust kernel primitives for **`.jos` (JSON Operating System)**: deterministic RFC 8785 JSON Canonicalization Scheme (JCS) serialization, FIPS 180-4 SHA-256 (`art_<64-hex>`) content addressing, and monotonic capability verification (`Caps(child) <= Caps(invoker)`).

## Quick Start

```toml
[dependencies]
jos-core = "2.5.0"
```

```rust
use jos_core::seal_atom;

fn main() {
    let (canonical_json, art_id) = seal_atom(
        "voice-payment-guard",
        "Caps(child)<=Caps(invoker)|max_mxn=500|4-JOSID=quorum_ok",
    );
    assert!(art_id.starts_with("art_"));
    println!("Crystal: {art_id}\nCanonical JSON: {canonical_json}");
}
```

## Run Tests & Benchmarks

```sh
cargo test -p jos-core
cargo run --release -p jos-core --example jcr_bench -- "voice-payment-guard" "max_mxn=500"
```

## Links

- Open Standard & Spec: https://jos.mx
- Vault & Cloud Hub: https://josfox.cloud
- Repository: https://github.com/josfox-jos/jos
- License: Apache-2.0
