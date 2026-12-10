use std::env;
use std::fs;
use std::process;

fn run() -> Result<(), String> {
    let path = env::args()
        .nth(1)
        .unwrap_or_else(|| "vectors.json".to_string());
    let src = fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {}", path, e))?;
    let (target, checks) = kindelia_vectors::verify_suite(&src)?;
    println!("ok: {} checks passed ({})", checks, target);
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {}", err);
        process::exit(1);
    }
}
