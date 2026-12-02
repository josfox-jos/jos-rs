//! Official Rust SDK for **JOSFOX Cloud** (`https://josfox.cloud`):
//! content-addressed `.jos` vault references and integrity verification.

pub use jos_core::{seal_atom, sha256_hex, JosValue};

pub const VERSION: &str = "0.1.0";
pub const HUB_ORIGIN: &str = "https://hub.josfox.cloud";

/// Build a canonical JOSFOX vault key reference (`vault://<vendor>/api_key`).
pub fn vault_key_ref(vendor: &str) -> String {
    format!("vault://{}/api_key", vendor.trim().to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vault_ref() {
        assert_eq!(vault_key_ref("Anthropic"), "vault://anthropic/api_key");
    }
}
