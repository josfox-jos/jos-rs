use jos_core::seal_atom;
use std::time::Instant;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let name = args.get(1).map(String::as_str).unwrap_or("polyglot-hello");
    let objective = args.get(2).map(String::as_str).unwrap_or("Verify cross-language parity");
    let (_, art) = seal_atom(name, objective);
    for _ in 0..500 { let _ = seal_atom(name, objective); }
    let mut prev = art.clone();
    let t0 = Instant::now();
    for step in 0..1000 {
        let obj = format!("step={}|prev={}|cap=payments:transfer:max_500", step, &prev[..20]);
        let (_, next) = seal_atom("voice-step", &obj);
        prev = next;
    }
    let ms = t0.elapsed().as_nanos() as f64 / 1e6;
    println!("{{\"art\":\"{}\",\"chain_1000_ms\":{:.4},\"final_chain_art\":\"{}\"}}", art, ms, prev);
}
