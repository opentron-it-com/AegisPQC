use jvmai_core::{dispatch, CoreState};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

#[test]
fn all_frontend_commands_return_contract_shapes() {
    let state = CoreState::in_memory();
    let audit = dispatch(&state, "egress.audit", json!({ "runId": "run-1" })).unwrap();
    assert_eq!(audit, json!([]));

    let verification = dispatch(&state, "egress.verify", json!({ "runId": "run-1" })).unwrap();
    assert_eq!(verification["chain"]["ok"], true);
    assert_eq!(verification["lastSeq"], 0);
    assert_eq!(verification["degraded"], false);
    assert_eq!(verification["unpersistedCount"], 0);

    assert_eq!(dispatch(&state, "patch.list", json!({ "runId": "run-1" })).unwrap(), json!([]));
    let policy = dispatch(&state, "policy.get", Value::Null).unwrap();
    assert_eq!(policy["version"], "unconfigured");
    assert_eq!(policy["rules"], json!([]));

    let readiness = dispatch(&state, "readiness.get", json!({ "runId": "run-1" })).unwrap();
    assert_eq!(readiness["runId"], "run-1");
    for boundary in ["application", "identity", "keyManagement", "transport"] {
        assert!(readiness["byBoundary"][boundary].is_number());
    }
    assert!(readiness["computedAt"].as_str().unwrap().contains('T'));
}

#[test]
fn appends_verifiable_audit_entries_and_filters_from_sequence() {
    let state = CoreState::in_memory();
    let first = dispatch(&state, "egress.record", json!({"runId":"run-a","payload":{"payloadId":"p1","provider":"local","content":"secret"},"allowed":false,"reason":"REDACTED"})).unwrap();
    let second = dispatch(&state, "egress.record", json!({"runId":"run-a","payload":{"payloadId":"p2","provider":"local","content":"safe"},"allowed":true})).unwrap();
    assert_eq!(first["seq"], 1);
    assert_eq!(second["seq"], 2);
    assert_eq!(first["decision"]["allowed"], false);
    assert_eq!(first["payloadSha256"].as_str().unwrap().len(), 64);

    let all = dispatch(&state, "egress.audit", json!({"runId":"run-a"})).unwrap();
    assert_eq!(all.as_array().unwrap().len(), 2);
    assert_eq!(all[1]["prevEntrySha256"], first["entrySha256"]);
    let check = dispatch(&state, "egress.verify", json!({"runId":"run-a"})).unwrap();
    assert_eq!(check["chain"]["ok"], true);
    assert_eq!(check["lastSeq"], 2);
    let tail = dispatch(&state, "egress.audit", json!({"runId":"run-a","fromSeq":2})).unwrap();
    assert_eq!(tail.as_array().unwrap().len(), 1);
    assert_eq!(tail[0]["seq"], 2);
}

#[test]
fn persists_policy_and_patch_state_across_reopen() {
    let path = std::env::temp_dir().join(format!("jvmai-test-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&path);
    {
        let state = CoreState::open(&path).unwrap();
        let policy = json!({"version":"test-1","rules":[]});
        assert_eq!(dispatch(&state, "policy.set", json!({"policy":policy})).unwrap(), policy);
        let patch = json!({"id":"patch-1","findingId":"finding-1","target":"java"});
        dispatch(&state, "patch.upsert", json!({"runId":"run-a","patch":patch})).unwrap();
    }
    let state = CoreState::open(&path).unwrap();
    assert_eq!(dispatch(&state, "policy.get", Value::Null).unwrap()["version"], "test-1");
    assert_eq!(dispatch(&state, "patch.list", json!({"runId":"run-a"})).unwrap()[0]["id"], "patch-1");
    let _ = std::fs::remove_file(path);
}

#[test]
fn scans_local_crypto_markers_and_derives_inventory_readiness() {
    let root = std::env::temp_dir().join(format!("jvmai-scan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("TlsClient.java"), "Signature.getInstance(\"SHA256withRSA\");\\nKeyAgreement.getInstance(\"ECDH\");").unwrap();
    let state = CoreState::in_memory();
    let result = dispatch(&state, "crypto.scan", json!({"runId":"scan-test","path":root.to_string_lossy()})).unwrap();
    assert!(result["count"].as_u64().unwrap() >= 2);
    assert_eq!(result["confidence"], "heuristic");
    assert_eq!(result["sourceContentLeavesDevice"], true);
    let inventory = dispatch(&state, "crypto.inventory", json!({"runId":"scan-test"})).unwrap();
    assert!(inventory["findings"].as_array().unwrap().iter().any(|f| f["algorithm"] == "RSA"));
    let plan = dispatch(&state, "crypto.migrationPlan", json!({"runId":"scan-test"})).unwrap();
    assert_eq!(plan["automaticallyApplied"], false);
    assert!(!plan["items"].as_array().unwrap().is_empty());
    let readiness = dispatch(&state, "readiness.get", json!({"runId":"scan-test"})).unwrap();
    assert_eq!(readiness["configured"], false);
    assert_eq!(readiness["scoreStatus"], "insufficient-evidence");
    assert_eq!(readiness["overall"], 0);
    assert!(readiness["classicalFindings"].as_u64().unwrap() >= 2);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn rejects_missing_run_id_and_bad_audit_cursor() {
    let state = CoreState::in_memory();
    assert_eq!(dispatch(&state, "egress.audit", json!({})).unwrap_err().code, "INVALID_ARGUMENT");
    assert_eq!(dispatch(&state, "egress.verify", json!({ "runId": " " })).unwrap_err().code, "INVALID_ARGUMENT");
    assert_eq!(dispatch(&state, "egress.audit", json!({ "runId": "run-1", "fromSeq": 0 })).unwrap_err().code, "INVALID_ARGUMENT");
}

#[test]
fn json_rpc_harness_serves_identity_and_contract_command() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pqc-harness"))
        .arg("--stdio")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start built harness");
    {
        let stdin = child.stdin.as_mut().expect("child stdin");
        writeln!(stdin, "{{\"id\":1,\"method\":\"harness.identity\",\"params\":{{}}}}").unwrap();
        writeln!(stdin, "{{\"id\":2,\"method\":\"egress.verify\",\"params\":{{\"runId\":\"rpc-test\"}}}}").unwrap();
    }
    let output = child.wait_with_output().expect("read harness output");
    assert!(output.status.success());
    let stdout = BufReader::new(output.stdout.as_slice());
    let responses: Vec<Value> = stdout.lines()
        .map(|line| serde_json::from_str(&line.unwrap()).unwrap())
        .collect();
    assert_eq!(responses.len(), 2);
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["result"]["implementation"], "rust");
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[1]["result"]["degraded"], false);
    assert_eq!(responses[1]["result"]["lastSeq"], 0);
}

#[test]
fn rejects_unknown_commands() {
    let state = CoreState::in_memory();
    assert_eq!(dispatch(&state, "not.a.command", json!({})).unwrap_err().code, "METHOD_NOT_FOUND");
}
