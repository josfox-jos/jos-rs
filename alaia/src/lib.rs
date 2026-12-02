//! Official Rust `.jos` multi-agent Swarm DAG orchestrator (`ALAIA`).
pub use jos_core::{seal_atom, sha256_hex, verify_atom};
pub const VERSION: &str = "0.1.0";

/// Seal and verify an ALAIA swarm task atom (`PSDK3` + `PSDK4`).
pub fn seal_swarm_task(task_id: &str, objective: &str) -> Result<(String, String), String> {
    let (json, art) = seal_atom(task_id, objective);
    let verified = verify_atom(&json)?;
    debug_assert_eq!(art, verified);
    Ok((json, art))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_seal_swarm_task_roundtrip() {
        let (json, art) = seal_swarm_task("alaia-dag-step", "Execute parallel verification").unwrap();
        assert!(art.starts_with("art_") && art.len() == 68);
        assert_eq!(verify_atom(&json).unwrap(), art);
    }
}
