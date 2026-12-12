use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, Write};

fn binary_sha256() -> Result<String, String> {
    let path = std::env::current_exe().map_err(|e| e.to_string())?;
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn handle(request: Value) -> Value {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let params = request.get("params").cloned().unwrap_or_else(|| json!({}));

    let result = if method == "harness.identity" {
        binary_sha256().map(|hash| json!({
            "implementation": "rust",
            "crateVersion": env!("CARGO_PKG_VERSION"),
            "gitSha": option_env!("JVMAI_GIT_SHA").unwrap_or("unknown"),
            "binarySha256": hash
        })).map_err(|message| ("INTERNAL", message))
    } else {
        let state_path = jvmai_core::default_state_path();
        match jvmai_core::CoreState::open(state_path) {
            Ok(state) => jvmai_core::dispatch(&state, method, params)
                .map_err(|error| (error.code, error.message)),
            Err(error) => Err((error.code, error.message)),
        }
    };

    match result {
        Ok(value) => json!({ "id": id, "result": value }),
        Err((code, message)) => json!({ "id": id, "error": { "code": code, "message": message } }),
    }
}

fn main() {
    if std::env::args().nth(1).as_deref() != Some("--stdio") {
        eprintln!("usage: pqc-harness --stdio");
        std::process::exit(2);
    }

    let stdin = io::stdin();
    let mut stdout = io::BufWriter::new(io::stdout().lock());
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(error) => { eprintln!("stdin read error: {error}"); break; }
        };
        let response = match serde_json::from_str::<Value>(&line) {
            Ok(request) => handle(request),
            Err(error) => json!({ "id": null, "error": { "code": "INVALID_JSON", "message": error.to_string() } }),
        };
        if writeln!(stdout, "{response}").and_then(|_| stdout.flush()).is_err() {
            break;
        }
    }
}
