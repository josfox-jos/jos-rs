//! Official zero-dependency Rust primitives for `.jos` (JSON Operating System):
//! deterministic SHA-256 (FIPS 180-4), RFC 8785 JSON Canonicalization Scheme (JCS),
//! `art_<sha256>` crystal sealing, and fail-closed verification (`PSDK1`–`PSDK6`).

use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Semantic version of `jos-core`.
pub const VERSION: &str = "0.1.0";
/// Default artifact metadata version; do not change when releasing the SDK.
pub const ATOM_META_VERSION: &str = "0.1.0";

/// Check fields against the canonical atom schema, counting Unicode scalars.
pub fn try_seal_atom(name: &str, objective: &str) -> Result<(String, String), String> {
    if name.is_empty() || name.chars().count() > 128 || objective.chars().count() > 1000 {
        return Err("invalid atom fields".into());
    }
    Ok(seal_atom(name, objective))
}

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Compute lowercase hex FIPS 180-4 SHA-256 digest of `data` with zero external dependencies.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 { msg.push(0); }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(temp1);
            d = c; c = b; b = a; a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h { let _ = write!(&mut out, "{:08x}", word); }
    out
}

/// Minimal JSON AST for deterministic RFC 8785 JCS canonicalization and parsing.
#[derive(Clone, Debug, PartialEq)]
pub enum JosValue {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Array(Vec<JosValue>),
    Object(BTreeMap<String, JosValue>),
}

pub fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => { let _ = write!(&mut out, "\\u{:04x}", c as u32); }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

struct JParser<'a> { b: &'a [u8], p: usize }
impl<'a> JParser<'a> {
    fn hex4(&mut self) -> Result<u32, String> {
        if self.b.len() - self.p < 4 { return Err("bad unicode escape".into()); }
        let bytes = &self.b[self.p..self.p+4];
        if !bytes.iter().all(u8::is_ascii_hexdigit) { return Err("bad hex".into()); }
        let text = std::str::from_utf8(bytes).map_err(|_| "bad hex")?;
        self.p += 4;
        u32::from_str_radix(text, 16).map_err(|_| "bad hex".into())
    }
    fn ws(&mut self) { while self.p < self.b.len() && matches!(self.b[self.p], b' ' | b'\t' | b'\r' | b'\n') { self.p += 1; } }
    fn parse_str(&mut self) -> Result<String, String> {
        self.ws();
        if self.p >= self.b.len() || self.b[self.p] != b'"' { return Err("expected string".into()); }
        self.p += 1;
        let mut raw = Vec::new();
        while self.p < self.b.len() {
            let c = self.b[self.p]; self.p += 1;
            if c == b'"' { return String::from_utf8(raw).map_err(|_| "utf8".into()); }
            if c < 0x20 { return Err("raw control char".into()); }
            if c == b'\\' {
                if self.p >= self.b.len() { return Err("eof escape".into()); }
                let e = self.b[self.p]; self.p += 1;
                match e {
                    b'"' | b'\\' | b'/' => raw.push(e),
                    b'b' => raw.push(0x08), b'f' => raw.push(0x0c),
                    b'n' => raw.push(b'\n'), b'r' => raw.push(b'\r'), b't' => raw.push(b'\t'),
                    b'u' => {
                        let mut cp = self.hex4()?;
                        if (0xd800..=0xdbff).contains(&cp) {
                            if !self.b[self.p..].starts_with(b"\\u") { return Err("missing low surrogate".into()); }
                            self.p += 2;
                            let low = self.hex4()?;
                            if !(0xdc00..=0xdfff).contains(&low) { return Err("invalid low surrogate".into()); }
                            cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
                        }
                        let ch = char::from_u32(cp).ok_or_else(|| "surrogate".to_string())?;
                        let mut buf = [0u8; 4];
                        raw.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                    }
                    _ => return Err("bad escape".into()),
                }
            } else { raw.push(c); }
        }
        Err("unclosed string".into())
    }
    fn parse_val(&mut self, depth: usize) -> Result<JosValue, String> {
        if depth > 32 { return Err("depth".into()); }
        self.ws();
        if self.p >= self.b.len() { return Err("eof".into()); }
        match self.b[self.p] {
            b'"' => Ok(JosValue::Str(self.parse_str()?)),
            b'{' => {
                self.p += 1; self.ws();
                let mut m = BTreeMap::new();
                if self.p < self.b.len() && self.b[self.p] == b'}' { self.p += 1; return Ok(JosValue::Object(m)); }
                loop {
                    let k = self.parse_str()?;
                    if m.contains_key(&k) { return Err("duplicate key".into()); }
                    self.ws();
                    if self.p >= self.b.len() || self.b[self.p] != b':' { return Err("expected :".into()); }
                    self.p += 1;
                    let v = self.parse_val(depth + 1)?;
                    m.insert(k, v);
                    self.ws();
                    if self.p < self.b.len() && self.b[self.p] == b',' { self.p += 1; continue; }
                    if self.p < self.b.len() && self.b[self.p] == b'}' { self.p += 1; break; }
                    return Err("expected }".into());
                }
                Ok(JosValue::Object(m))
            }
            b'[' => {
                self.p += 1; self.ws();
                let mut arr = Vec::new();
                if self.p < self.b.len() && self.b[self.p] == b']' { self.p += 1; return Ok(JosValue::Array(arr)); }
                loop {
                    arr.push(self.parse_val(depth + 1)?);
                    self.ws();
                    if self.p < self.b.len() && self.b[self.p] == b',' { self.p += 1; continue; }
                    if self.p < self.b.len() && self.b[self.p] == b']' { self.p += 1; break; }
                    return Err("expected ]".into());
                }
                Ok(JosValue::Array(arr))
            }
            b't' if self.b[self.p..].starts_with(b"true") => { self.p += 4; Ok(JosValue::Bool(true)) }
            b'f' if self.b[self.p..].starts_with(b"false") => { self.p += 5; Ok(JosValue::Bool(false)) }
            b'n' if self.b[self.p..].starts_with(b"null") => { self.p += 4; Ok(JosValue::Null) }
            b'-' | b'0'..=b'9' => {
                let st = self.p;
                if self.b[self.p] == b'-' { self.p += 1; }
                while self.p < self.b.len() && self.b[self.p].is_ascii_digit() { self.p += 1; }
                let s = std::str::from_utf8(&self.b[st..self.p]).map_err(|_| "int")?;
                let digits = s.strip_prefix('-').unwrap_or(s);
                if digits.len() > 1 && digits.starts_with('0') { return Err("leading zero".into()); }
                let n = s.parse::<i64>().map_err(|_| "int")?;
                if !(-9007199254740992..=9007199254740992).contains(&n) {
                    return Err("integer outside exact JOS range".into());
                }
                Ok(JosValue::Int(n))
            }
            _ => Err("unexpected token".into()),
        }
    }
}

impl JosValue {
    /// Parse UTF-8 JSON string strictly (no trailing tokens, no duplicate keys).
    pub fn parse(input: &str) -> Result<JosValue, String> {
        let mut jp = JParser { b: input.as_bytes(), p: 0 };
        let v = jp.parse_val(0)?;
        jp.ws();
        if jp.p != jp.b.len() { return Err("trailing bytes".into()); }
        Ok(v)
    }
    /// Serialize value to canonical RFC 8785 JCS string.
    pub fn to_jcs(&self) -> String {
        match self {
            JosValue::Null => "null".to_string(),
            JosValue::Bool(true) => "true".to_string(),
            JosValue::Bool(false) => "false".to_string(),
            JosValue::Int(n) => n.to_string(),
            JosValue::Str(s) => escape_json_str(s),
            JosValue::Array(items) => format!("[{}]", items.iter().map(|v| v.to_jcs()).collect::<Vec<_>>().join(",")),
            JosValue::Object(map) => {
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
                format!("{{{}}}", entries.into_iter().map(|(k, v)| format!("{}:{}", escape_json_str(k), v.to_jcs())).collect::<Vec<_>>().join(","))
            },
        }
    }
    pub fn as_str(&self) -> Option<&str> { if let JosValue::Str(s) = self { Some(s) } else { None } }
    pub fn as_obj(&self) -> Option<&BTreeMap<String, JosValue>> { if let JosValue::Object(m) = self { Some(m) } else { None } }
}

/// Seal a `.jos 2.0` intention atom and return `(sealed_jcs_json, art_id)`.
pub fn seal_atom(name: &str, objective: &str) -> (String, String) {
    let mut jos_hdr = BTreeMap::new();
    jos_hdr.insert("kind".into(), JosValue::Str("atom".into()));
    jos_hdr.insert("version".into(), JosValue::Str("2.0.0".into()));
    let mut meta = BTreeMap::new();
    meta.insert("name".into(), JosValue::Str(name.into()));
    meta.insert("version".into(), JosValue::Str(ATOM_META_VERSION.into()));
    let mut intention = BTreeMap::new();
    intention.insert("objective".into(), JosValue::Str(objective.into()));
    let mut empty_integ = BTreeMap::new();
    empty_integ.insert("hash".into(), JosValue::Str(String::new()));
    empty_integ.insert("signature".into(), JosValue::Str(String::new()));
    let mut doc = BTreeMap::new();
    doc.insert("integrity".into(), JosValue::Object(empty_integ));
    doc.insert("intention".into(), JosValue::Object(intention));
    doc.insert("jos".into(), JosValue::Object(jos_hdr));
    doc.insert("meta".into(), JosValue::Object(meta));
    let digest = sha256_hex(JosValue::Object(doc.clone()).to_jcs().as_bytes());
    let mut sealed_integ = BTreeMap::new();
    sealed_integ.insert("hash".into(), JosValue::Str(format!("sha256:{}", digest)));
    sealed_integ.insert("signature".into(), JosValue::Str(String::new()));
    doc.insert("integrity".into(), JosValue::Object(sealed_integ));
    (JosValue::Object(doc).to_jcs(), format!("art_{}", digest))
}

/// Fail-closed `.jos 2.0` document verifier (`PSDK4`): validates structure and `integrity.hash`.
pub fn verify_atom(doc_json: &str) -> Result<String, String> {
    let mut root = match JosValue::parse(doc_json)? { JosValue::Object(m) => m, _ => return Err("root must be object".into()) };
    let jos = root.get("jos").and_then(JosValue::as_obj).ok_or("missing jos")?;
    let kind = jos.get("kind").and_then(JosValue::as_str).ok_or("missing jos.kind")?;
    if !matches!(kind, "atom" | "flow" | "service" | "persona" | "template" | "crystal" | "directory" | "engine") { return Err("unknown jos.kind".into()); }
    let ver = jos.get("version").and_then(JosValue::as_str).ok_or("missing jos.version")?;
    let segs: Vec<&str> = ver.split('.').collect();
    if segs.len() != 3 || segs.iter().any(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit())) { return Err("invalid jos.version".into()); }
    let name = root.get("meta").and_then(JosValue::as_obj).and_then(|m| m.get("name")).and_then(JosValue::as_str).ok_or("missing meta.name")?;
    if name.is_empty() || name.chars().count() > 128 { return Err("invalid meta.name length".into()); }
    if let Some(intention) = root.get("intention") {
        let intention = intention.as_obj().ok_or("invalid intention")?;
        if let Some(objective) = intention.get("objective") {
            let objective = objective.as_str().ok_or("invalid objective")?;
            if objective.chars().count() > 1000 { return Err("invalid objective length".into()); }
        }
    }
    let hash_str = root.get("integrity").and_then(JosValue::as_obj).and_then(|i| i.get("hash")).and_then(JosValue::as_str).ok_or("missing integrity.hash")?.to_string();
    let want_hex = hash_str.strip_prefix("sha256:").ok_or("bad hash prefix")?;
    if want_hex.len() != 64 { return Err("bad hash len".into()); }
    let legacy = ver.starts_with("1.0.") && root.get("integrity")
        .and_then(JosValue::as_obj).map(|i| !i.contains_key("signature")).unwrap_or(false);
    if let Some(JosValue::Object(integ)) = root.get_mut("integrity") {
        integ.insert("hash".into(), JosValue::Str(String::new()));
    }
    let legacy_hex = if legacy { Some(sha256_hex(JosValue::Object(root.clone()).to_jcs().as_bytes())) } else { None };
    if let Some(JosValue::Object(integ)) = root.get_mut("integrity") {
        // Section 8.1: absent signature is inserted for the canonical hash.
        integ.insert("signature".into(), JosValue::Str(String::new()));
    }
    let got_hex = sha256_hex(JosValue::Object(root).to_jcs().as_bytes());
    if got_hex != want_hex && legacy_hex.as_deref() != Some(want_hex) {
        return Err("integrity.hash mismatch".into());
    }
    Ok(format!("art_{}", got_hex))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_polyglot_spec_vectors_file() {
        let raw = include_str!("../tests/vectors.json");
        let root = JosValue::parse(raw).expect("parse vectors.json");
        let cases = match root.as_obj().unwrap().get("cases").unwrap() { JosValue::Array(a) => a, _ => panic!("cases") };
        assert_eq!(cases.len(), 6);
        for c in cases {
            let m = c.as_obj().unwrap();
            let op = m.get("op").unwrap().as_str().unwrap();
            match op {
                "sha256" => {
                    let inp = m.get("input_utf8").unwrap().as_str().unwrap();
                    let exp = m.get("expect_hex").unwrap().as_str().unwrap();
                    assert_eq!(sha256_hex(inp.as_bytes()), exp);
                }
                "jcs" => {
                    let inp = m.get("input").unwrap();
                    let exp = m.get("expect_jcs").unwrap().as_str().unwrap();
                    assert_eq!(inp.to_jcs(), exp);
                }
                "seal_atom" => {
                    let inp = m.get("input").unwrap().as_obj().unwrap();
                    let (sealed, art) = seal_atom(inp.get("name").unwrap().as_str().unwrap(), inp.get("objective").unwrap().as_str().unwrap());
                    let exp_art = m.get("expect_art").unwrap().as_str().unwrap();
                    assert_eq!(art, exp_art);
                    assert_eq!(verify_atom(&sealed).unwrap(), exp_art);
                }
                "verify_tamper" => {
                    let sj = m.get("sealed_json").unwrap().as_str().unwrap();
                    assert!(verify_atom(sj).is_err());
                }
                other => panic!("unknown op {}", other),
            }
        }
        assert!(verify_atom("{not-json").is_err());
        let svc_pre = "{\"integrity\":{\"hash\":\"\",\"signature\":\"\"},\"jos\":{\"kind\":\"service\",\"profiles\":[\"projects/1\"],\"version\":\"2.0.0\"},\"meta\":{\"author\":\"Jos\",\"name\":\"hub-svc\",\"version\":\"0.1.0\"}}";
        let svc_hex = sha256_hex(svc_pre.as_bytes());
        let svc_signed = format!("{{\"jos\":{{\"kind\":\"service\",\"profiles\":[\"projects/1\"],\"version\":\"2.0.0\"}},\"meta\":{{\"author\":\"Jos\",\"name\":\"hub-svc\",\"version\":\"0.1.0\"}},\"integrity\":{{\"hash\":\"sha256:{}\",\"signature\":\"ed25519:abc\"}}}}", svc_hex);
        assert_eq!(verify_atom(&svc_signed).unwrap(), format!("art_{}", svc_hex));
        let bad_kind = svc_signed.replace("\"service\"", "\"runbook\"");
        assert!(verify_atom(&bad_kind).is_err());
    }
}


#[cfg(test)]
mod native_p0_regressions {
    use super::*;
    #[test]
    fn missing_signature_2x() {
        let (doc, art) = try_seal_atom("fox", "test").unwrap();
        let omitted = doc.replace(",\"signature\":\"\"", "");
        assert_eq!(verify_atom(&omitted).unwrap(), art);
    }
    #[test]
    fn unicode_and_key_order() {
        assert_eq!(JosValue::parse(r#""\ud83e\udd8a""#).unwrap(), JosValue::Str("🦊".into()));
        assert!(JosValue::parse(r#""\ud83e""#).is_err());
        assert!(JosValue::parse(r#""\udd8a""#).is_err());
        assert!(JosValue::parse(r#""\u+123""#).is_err());
        let v = JosValue::parse(r#"{"\ue000":1,"\ud800\udc00":2}"#).unwrap();
        assert_eq!(v.to_jcs(), "{\"\u{10000}\":2,\"\u{e000}\":1}");
    }
    #[test]
    fn limits_and_integer_grammar() {
        assert!(try_seal_atom("", "x").is_err());
        assert!(try_seal_atom(&"🦊".repeat(128), &"x".repeat(1000)).is_ok());
        assert!(try_seal_atom(&"🦊".repeat(129), "x").is_err());
        assert!(try_seal_atom("x", &"x".repeat(1001)).is_err());
        assert!(JosValue::parse("01").is_err());
        assert!(JosValue::parse("9007199254740993").is_err());
        assert_eq!(JosValue::parse("9007199254740992").unwrap().to_jcs(), "9007199254740992");
    }
}
