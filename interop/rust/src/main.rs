// Rust worker for the qaccs-op/1.0 schema (stdin envelope -> stdout result).
// Dependency-free so it builds offline. `digest` is intentionally not
// implemented here: the worker reports that instead of guessing a hash.
use std::io::Read;

fn round6(x: f64) -> f64 {
    (x * 1_000_000.0 + 0.5).floor() / 1_000_000.0
}

fn numbers(payload: &str) -> Vec<f64> {
    // Minimal scan for the "values" array; avoids a JSON dependency.
    let key = "\"values\"";
    let start = match payload.find(key) {
        Some(i) => i + key.len(),
        None => return Vec::new(),
    };
    let open = match payload[start..].find('[') {
        Some(i) => start + i + 1,
        None => return Vec::new(),
    };
    let close = match payload[open..].find(']') {
        Some(i) => open + i,
        None => return Vec::new(),
    };
    payload[open..close]
        .split(',')
        .filter_map(|t| t.trim().parse::<f64>().ok())
        .collect()
}

fn main() {
    let mut raw = String::new();
    if std::io::stdin().read_to_string(&mut raw).is_err() {
        eprintln!("could not read stdin");
        std::process::exit(1);
    }
    if !raw.contains("qaccs-op/1.0") {
        eprintln!("schema mismatch");
        std::process::exit(1);
    }
    if raw.contains("\"op\":\"digest\"") || raw.contains("\"op\": \"digest\"") {
        eprintln!("digest is not implemented in the Rust worker");
        std::process::exit(2);
    }
    let values = numbers(&raw);
    if values.is_empty() {
        eprintln!("no values in payload");
        std::process::exit(1);
    }
    if raw.contains("threshold") {
        let out: Vec<String> = values
            .iter()
            .map(|v| if *v >= 0.5 { "1.0".to_string() } else { "0.0".to_string() })
            .collect();
        println!("{{\"values\":[{}]}}", out.join(","));
        return;
    }
    let lo = values.iter().cloned().fold(f64::INFINITY, f64::min);
    let hi = values.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
    let span = hi - lo;
    let out: Vec<String> = values
        .iter()
        .map(|v| {
            let scaled = if span.abs() <= 1e-12 { 0.5 } else { (v - lo) / span };
            format!("{}", round6(scaled))
        })
        .collect();
    println!(
        "{{\"values\":[{}],\"min\":{},\"max\":{}}}",
        out.join(","),
        round6(lo),
        round6(hi)
    );
}
