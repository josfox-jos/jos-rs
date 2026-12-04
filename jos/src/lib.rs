//! Official Rust SDK and C ABI (`libjos`) for `.jos` (JSON Operating System).
//! Exposes both idiomatic safe Rust APIs and `extern "C"` FFI symbols for Swift, C, and C++.

pub use jos_core::{escape_json_str, seal_atom, try_seal_atom, sha256_hex, verify_atom, JosValue, VERSION};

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
    let Ok(n) = CStr::from_ptr(name).to_str() else { return std::ptr::null_mut(); };
    let Ok(obj) = CStr::from_ptr(objective).to_str() else { return std::ptr::null_mut(); };
    let Ok((json, _)) = try_seal_atom(n, obj) else { return std::ptr::null_mut(); };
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


// Status values are identical to the C99 backend. Do not renumber.
const OK: i32 = 0;
const E_NULL: i32 = 1;
const E_UTF8: i32 = 2;
const E_SCHEMA: i32 = 4;
const E_BUFFER: i32 = 6;
const E_INTERNAL: i32 = 7;
const E_LIMIT: i32 = 8;

/// Seal a UTF-8 atom without NUL truncation; query required bytes with NULL/0.
/// # Safety
/// All non-null input/output pointers must be valid for the declared lengths.
/// Outputs (including required and art) must be writable, properly aligned,
/// and nonoverlapping with each other and all inputs. No concurrent mutation.
#[no_mangle]
pub unsafe extern "C" fn jos_seal_atom_utf8(
    name: *const u8, name_len: usize, objective: *const u8, objective_len: usize,
    out_json: *mut c_char, cap: usize, required: *mut usize, out_art: *mut c_char,
) -> i32 {
    // Initialize outputs before attempting a recoverable operation.
    if !required.is_null() { *required = 0; }
    if !out_art.is_null() { *out_art = 0; }
    if !out_json.is_null() && cap > 0 { *out_json = 0; }
    if required.is_null() || out_art.is_null() || (out_json.is_null() && cap > 0)
        || (name.is_null() && name_len > 0) || (objective.is_null() && objective_len > 0) {
        return E_NULL;
    }
    if name_len > 512 || objective_len > 4000 { return E_LIMIT; }
    let run = std::panic::catch_unwind(|| {
        let nb = if name_len == 0 { &[][..] } else { std::slice::from_raw_parts(name, name_len) };
        let ob = if objective_len == 0 { &[][..] } else { std::slice::from_raw_parts(objective, objective_len) };
        let Ok(n) = std::str::from_utf8(nb) else { return E_UTF8; };
        let Ok(o) = std::str::from_utf8(ob) else { return E_UTF8; };
        let Ok((json, art)) = try_seal_atom(n, o) else { return E_SCHEMA; };
        let need = json.len() + 1;
        *required = need;
        if out_json.is_null() || cap < need { return E_BUFFER; }
        std::ptr::copy_nonoverlapping(json.as_ptr(), out_json.cast::<u8>(), json.len());
        *out_json.add(json.len()) = 0;
        std::ptr::copy_nonoverlapping(art.as_ptr(), out_art.cast::<u8>(), art.len());
        *out_art.add(art.len()) = 0;
        OK
    });
    match run {
        Ok(status) => status,
        Err(_) => { *required = 0; *out_art = 0; if cap > 0 { *out_json = 0; } E_INTERNAL }
    }
}

#[cfg(test)]
mod native_ffi_regressions {
    use super::*;
    #[test]
    fn invalid_utf8_and_empty() {
        let bad = [0xffu8, 0];
        let good = CString::new("fox").unwrap();
        let empty = CString::new("").unwrap();
        unsafe {
            assert!(jos_seal_atom_json(bad.as_ptr().cast(), good.as_ptr()).is_null());
            assert!(jos_seal_atom_json(good.as_ptr(), bad.as_ptr().cast()).is_null());
            assert!(jos_seal_atom_json(empty.as_ptr(), good.as_ptr()).is_null());
            assert!(jos_verify_atom_json(bad.as_ptr().cast()).is_null());
            jos_string_free(std::ptr::null_mut());
        }
    }
    #[test]
    fn explicit_lengths_and_capacity() {
        let n = b"a\0b";
        let o = "日本語🦊\0\"".as_bytes();
        let (want, id) = try_seal_atom("a\0b", std::str::from_utf8(o).unwrap()).unwrap();
        let mut need = 0usize;
        let mut art = [0 as c_char; 69];
        unsafe {
            assert_eq!(jos_seal_atom_utf8(n.as_ptr(), n.len(), o.as_ptr(), o.len(),
                std::ptr::null_mut(), 0, &mut need, art.as_mut_ptr()), E_BUFFER);
            assert_eq!(need, want.len()+1);
            let mut buf = vec![0 as c_char; need];
            assert_eq!(jos_seal_atom_utf8(n.as_ptr(), n.len(), o.as_ptr(), o.len(),
                buf.as_mut_ptr(), buf.len()-1, &mut need, art.as_mut_ptr()), E_BUFFER);
            assert_eq!(art[0], 0);
            assert_eq!(jos_seal_atom_utf8(n.as_ptr(), n.len(), o.as_ptr(), o.len(),
                buf.as_mut_ptr(), buf.len(), &mut need, art.as_mut_ptr()), OK);
            assert_eq!(CStr::from_ptr(buf.as_ptr()).to_str().unwrap(), want);
            assert_eq!(CStr::from_ptr(art.as_ptr()).to_str().unwrap(), id);
        }
    }
}
