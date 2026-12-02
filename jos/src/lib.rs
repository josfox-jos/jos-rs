//! Official Rust SDK and C ABI (`libjos`) for `.jos` (JSON Operating System).
//! Exposes both idiomatic safe Rust APIs and `extern "C"` FFI symbols for Swift, C, and C++.

pub use jos_core::{escape_json_str, seal_atom, sha256_hex, verify_atom, JosValue, VERSION};

use std::ffi::{CStr, CString};
use std::os::raw::c_char;

/// C ABI: Compute SHA-256 artifact ID (`art_<hex>`) of arbitrary UTF-8 bytes.
/// Caller must free the returned pointer using `jos_string_free`.
#[no_mangle]
pub unsafe extern "C" fn jos_art_id_from_str(input: *const c_char) -> *mut c_char {
    if input.is_null() {
        return std::ptr::null_mut();
    }
    let s = CStr::from_ptr(input).to_bytes();
    let art = format!("art_{}", sha256_hex(s));
    CString::new(art).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

/// C ABI: Seal a `.jos 2.0` intention atom from `(name, objective)` C strings and return canonical JCS JSON.
/// Caller must free the returned pointer using `jos_string_free`.
#[no_mangle]
pub unsafe extern "C" fn jos_seal_atom_json(name: *const c_char, objective: *const c_char) -> *mut c_char {
    if name.is_null() || objective.is_null() {
        return std::ptr::null_mut();
    }
    let n = CStr::from_ptr(name).to_string_lossy();
    let obj = CStr::from_ptr(objective).to_string_lossy();
    let (json, _) = seal_atom(&n, &obj);
    CString::new(json).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

/// C ABI: Verify a sealed `.jos 2.0` JSON string (`PSDK4`) and return `art_<hex>` (or NULL on tamper/invalid).
/// Caller must free the returned pointer using `jos_string_free`.
#[no_mangle]
pub unsafe extern "C" fn jos_verify_atom_json(doc_json: *const c_char) -> *mut c_char {
    if doc_json.is_null() {
        return std::ptr::null_mut();
    }
    let Ok(s) = CStr::from_ptr(doc_json).to_str() else {
        return std::ptr::null_mut();
    };
    match verify_atom(s) {
        Ok(art) => CString::new(art).map(CString::into_raw).unwrap_or(std::ptr::null_mut()),
        Err(_) => std::ptr::null_mut(),
    }
}

/// C ABI: Free a string allocated by `libjos`.
#[no_mangle]
pub unsafe extern "C" fn jos_string_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        drop(CString::from_raw(ptr));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_c_abi_roundtrip() {
        let name = CString::new("swift-overlay").unwrap();
        let obj = CString::new("Seal macOS NSPanel state").unwrap();
        unsafe {
            let raw = jos_seal_atom_json(name.as_ptr(), obj.as_ptr());
            assert!(!raw.is_null());
            let s = CStr::from_ptr(raw).to_str().unwrap().to_string();
            assert!(s.contains("\"name\":\"swift-overlay\""));
            assert!(s.contains("\"hash\":\"sha256:"));
            let verified = jos_verify_atom_json(raw);
            assert!(!verified.is_null());
            let art = CStr::from_ptr(verified).to_str().unwrap().to_string();
            assert!(art.starts_with("art_") && art.len() == 68);
            jos_string_free(verified);
            jos_string_free(raw);
        }
    }
}
