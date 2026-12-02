//! Official Rust KRMEN L0-L5 `.jos` multi-device UI compiler (`desktop`, `tablet`, `ios`, `android`, `foldable_duo`, `kiosk`, `vr_headset`).
pub use jos_core::{seal_atom, sha256_hex, verify_atom};
pub const VERSION: &str = "0.1.0";
pub const DEVICES: [&str; 7] = ["desktop", "tablet", "ios", "android", "foldable_duo", "kiosk", "vr_headset"];

/// Check whether `device` is one of the 7 canonical KRMEN viewport targets.
pub fn is_supported_device(device: &str) -> bool {
    DEVICES.contains(&device)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_krmen_devices_and_surface_seal() {
        assert_eq!(DEVICES.len(), 7);
        assert!(is_supported_device("desktop") && is_supported_device("vr_headset"));
        assert!(!is_supported_device("pager"));
        let (json, art) = seal_atom("krmen-surface", "Render zero-stress obsidian studio");
        assert_eq!(verify_atom(&json).unwrap(), art);
    }
}
