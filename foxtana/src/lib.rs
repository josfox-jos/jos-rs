//! Official Rust SDK for **FOXTANA** (`.jos` Coordinator):
//! Paso Cero context crystals and zero-drift `.jos 2.0` intention contracts.

pub use jos_core::{seal_atom, sha256_hex, JosValue};

pub const VERSION: &str = "0.1.0";

/// Crystallize a FOXTANA Paso Cero intention atom and return `(canonical_jcs, art_id)`.
pub fn crystallize_intention(name: &str, objective: &str) -> (String, String) {
    seal_atom(name, objective)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crystallize_intention() {
        let (_, art) = crystallize_intention("paso-cero", "Mount .jos context crystal");
        assert!(art.starts_with("art_"));
    }
}
