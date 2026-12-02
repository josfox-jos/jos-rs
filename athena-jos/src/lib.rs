//! Official native Rust & C ABI implementation of the **ATHENA** L2 Judge Engine
//! (`specs/engines/judge/0.1.0/SPEC.md` — `0.1.1` Gate E0, Stage 1, `ATH-008`, `ATH-007`).
//! The `.jos` kernel (`jos-core`) never grades; `athena-jos` grades deterministically
//! and writes sealed `grade` blocks for receipts and routing signals.

use jos_core::{escape_json_str, sha256_hex};

pub const VERSION: &str = "0.1.0";
pub const JUDGE_SPEC_VERSION: &str = "0.1.1";

#[derive(Clone, Debug, PartialEq)]
pub struct GradeResult {
    pub efficiency: f64,
    pub context: f64,
    pub intention: f64,
    pub semantic: f64,
    pub skip_stage2: bool,
    pub composite: f64,
    pub grade: &'static str,
}

fn clamp01(x: f64) -> f64 {
    if x.is_nan() || x < 0.0 { 0.0 } else if x > 1.0 { 1.0 } else { x }
}

/// Gate `E0` (`engines/judge` §2): verify evidence byte budget, declared members, and exact `blob_<sha256>`.
pub fn verify_evidence_e0(
    declared_blob: &str,
    declared_members: &[&str],
    actual_bytes: &[u8],
    actual_members: &[&str],
    budget_bytes: usize,
) -> Result<String, &'static str> {
    if actual_bytes.len() > budget_bytes {
        return Err("evidence_over_budget");
    }
    for m in declared_members {
        if !actual_members.contains(m) {
            return Err("evidence_incomplete");
        }
    }
    let got_blob = format!("blob_{}", sha256_hex(actual_bytes));
    if got_blob != declared_blob {
        return Err("evidence_incomplete");
    }
    Ok(got_blob)
}

/// Normative letter grade (`engines/judge` §2): A >= 0.90, B >= 0.75, C >= 0.60, D >= 0.40, F < 0.40.
pub fn letter_of(composite: f64) -> &'static str {
    if composite >= 0.90 {
        "A"
    } else if composite >= 0.75 {
        "B"
    } else if composite >= 0.60 {
        "C"
    } else if composite >= 0.40 {
        "D"
    } else {
        "F"
    }
}

/// Compute Stage-1 + `ATH-008` gate + composite score (`0.45*sem + 0.25*eff + 0.20*int + 0.10*ctx`).
pub fn evaluate_grade(efficiency: f64, context: f64, intention: f64, semantic: Option<f64>) -> GradeResult {
    let eff = clamp01(efficiency);
    let ctx = clamp01(context);
    let intn = clamp01(intention);
    let skip_stage2 = eff < 0.50 || ctx < 0.30;
    let sem = if skip_stage2 { 0.0 } else { clamp01(semantic.unwrap_or(0.0)) };
    let raw = 0.45 * sem + 0.25 * eff + 0.20 * intn + 0.10 * ctx;
    let composite = (raw * 10000.0).round() / 10000.0;
    GradeResult {
        efficiency: eff,
        context: ctx,
        intention: intn,
        semantic: sem,
        skip_stage2,
        composite,
        grade: letter_of(composite),
    }
}

/// `ATH-007` router recommendation (`engines/judge` §4): requires >= 10 samples before trusting cell.
pub fn routing_recommendation(samples: usize, decayed_composite: f64) -> &'static str {
    if samples < 10 {
        "insufficient_samples"
    } else if decayed_composite >= 0.75 {
        "keep"
    } else if decayed_composite >= 0.50 {
        "escalate"
    } else {
        "downgrade"
    }
}

/// Render a canonical JCS `grade` receipt fragment (`engines/judge` §3).
pub fn render_receipt_grade_jcs(rubric_blob: &str, evidence_blob: &str, evidence_bytes: usize, g: &GradeResult) -> String {
    format!(
        "{{\"composite\":{:.4},\"evidence\":{{\"blob\":{},\"bytes\":{},\"complete\":true}},\"grade\":{},\"judge_version\":{},\"rubric\":{},\"stage1\":{{\"context\":{:.4},\"efficiency\":{:.4},\"intention\":{:.4}}}}}",
        g.composite,
        escape_json_str(evidence_blob),
        evidence_bytes,
        escape_json_str(g.grade),
        escape_json_str(JUDGE_SPEC_VERSION),
        escape_json_str(rubric_blob),
        g.context,
        g.efficiency,
        g.intention,
    )
}

/// C ABI: evaluate `ATH-008` + composite in basis points (`0..=10000`) from milli-scores (`0..=1000`).
#[no_mangle]
pub extern "C" fn athena_grade_bps(eff_milli: u32, ctx_milli: u32, int_milli: u32, sem_milli: u32) -> u32 {
    let g = evaluate_grade(
        (eff_milli as f64) / 1000.0,
        (ctx_milli as f64) / 1000.0,
        (int_milli as f64) / 1000.0,
        Some((sem_milli as f64) / 1000.0),
    );
    (g.composite * 10000.0).round() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gate_e0_and_ath008_and_composite() {
        let payload = b"complete release evidence";
        let blob = format!("blob_{}", sha256_hex(payload));
        assert_eq!(verify_evidence_e0(&blob, &["a.jos", "b.jos"], payload, &["a.jos", "b.jos", "c.jos"], 1024).unwrap(), blob);
        assert_eq!(verify_evidence_e0(&blob, &["a.jos", "missing.jos"], payload, &["a.jos"], 1024), Err("evidence_incomplete"));
        assert_eq!(verify_evidence_e0("blob_deadbeef", &["a.jos"], payload, &["a.jos"], 1024), Err("evidence_incomplete"));
        assert_eq!(verify_evidence_e0(&blob, &["a.jos"], payload, &["a.jos"], 4), Err("evidence_over_budget"));

        // Spec §3 example: eff=0.82, ctx=0.60, int=0.90, sem=0.88 -> 0.396 + 0.205 + 0.18 + 0.06 = 0.841 -> B
        let ok_g = evaluate_grade(0.82, 0.60, 0.90, Some(0.88));
        assert!(!ok_g.skip_stage2);
        assert_eq!(ok_g.composite, 0.841);
        assert_eq!(ok_g.grade, "B");

        // ATH-008 gate: efficiency < 0.50 forces skip_stage2 and semantic = 0.0
        let gated = evaluate_grade(0.40, 0.80, 0.90, Some(0.99));
        assert!(gated.skip_stage2);
        assert_eq!(gated.semantic, 0.0);
        assert_eq!(gated.composite, 0.36);
        assert_eq!(gated.grade, "F");

        // ATH-007 router thresholds + C ABI parity
        assert_eq!(routing_recommendation(9, 0.95), "insufficient_samples");
        assert_eq!(routing_recommendation(10, 0.84), "keep");
        assert_eq!(routing_recommendation(12, 0.62), "escalate");
        assert_eq!(routing_recommendation(12, 0.41), "downgrade");
        assert_eq!(athena_grade_bps(820, 600, 900, 880), 8410);
        let jcs = render_receipt_grade_jcs("blob_rubric", &blob, payload.len(), &ok_g);
        assert!(jcs.contains("\"grade\":\"B\"") && jcs.contains("\"complete\":true"));
    }
}
