use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt, fs, path::{Path, PathBuf}, sync::Mutex};

#[derive(Debug, PartialEq, Eq)]
pub struct IpcError { pub code: &'static str, pub message: String }
impl IpcError {
    fn invalid(message: impl Into<String>) -> Self { Self { code: "INVALID_ARGUMENT", message: message.into() } }
    fn internal(message: impl Into<String>) -> Self { Self { code: "INTERNAL", message: message.into() } }
    fn not_found(name: &str) -> Self { Self { code: "METHOD_NOT_FOUND", message: format!("unknown IPC command: {name}") } }
}
impl fmt::Display for IpcError { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{}: {}", self.code, self.message) } }
impl std::error::Error for IpcError {}

#[derive(Default, Serialize, Deserialize)]
struct Database {
    audits: BTreeMap<String, Vec<Value>>,
    patches: BTreeMap<String, Vec<Value>>,
    policy: Option<Value>,
    inventories: BTreeMap<String, Vec<Value>>,
    migration_plans: BTreeMap<String, Value>,
}

pub struct CoreState { path: PathBuf, db: Mutex<Database> }
impl CoreState {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, IpcError> {
        let path = path.into();
        let db = if path.exists() {
            serde_json::from_slice(&fs::read(&path).map_err(|e| IpcError::internal(e.to_string()))?)
                .map_err(|e| IpcError::internal(format!("invalid local state: {e}")))?
        } else { Database::default() };
        Ok(Self { path, db: Mutex::new(db) })
    }
    pub fn in_memory() -> Self { Self { path: PathBuf::new(), db: Mutex::new(Database::default()) } }
    fn persist(&self, db: &Database) -> Result<(), IpcError> {
        if self.path.as_os_str().is_empty() { return Ok(()); }
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) { fs::create_dir_all(parent).map_err(|e| IpcError::internal(e.to_string()))?; }
        let tmp = self.path.with_extension("tmp");
        let bytes = serde_json::to_vec(db).map_err(|e| IpcError::internal(e.to_string()))?;
        fs::write(&tmp, bytes).map_err(|e| IpcError::internal(e.to_string()))?;
        fs::rename(tmp, &self.path).map_err(|e| IpcError::internal(e.to_string()))
    }
}
fn required_run_id(args: &Value) -> Result<&str, IpcError> {
    args.get("runId").and_then(Value::as_str).filter(|s| !s.trim().is_empty())
        .ok_or_else(|| IpcError::invalid("runId must be a non-empty string"))
}
fn sha256(value: &Value) -> Result<String, IpcError> {
    let bytes = serde_json::to_vec(value).map_err(|e| IpcError::internal(e.to_string()))?;
    Ok(format!("{:x}", Sha256::digest(bytes)))
}
fn record_audit(state: &CoreState, args: &Value) -> Result<Value, IpcError> {
    let run_id = required_run_id(args)?.to_owned();
    let payload = args.get("payload").ok_or_else(|| IpcError::invalid("payload is required"))?;
    let allowed = args.get("allowed").and_then(Value::as_bool).ok_or_else(|| IpcError::invalid("allowed must be boolean"))?;
    let provider = payload.get("provider").and_then(Value::as_str).unwrap_or("local");
    let payload_id = payload.get("payloadId").and_then(Value::as_str).unwrap_or("unknown");
    let content = payload.get("content").cloned().unwrap_or(Value::Null);
    let payload_bytes = serde_json::to_vec(&content).map_err(|e| IpcError::internal(e.to_string()))?;
    let decision = if allowed { json!({"allowed": true}) } else { json!({"allowed": false, "reason": args.get("reason").and_then(Value::as_str).unwrap_or("POLICY_BLOCKED")}) };
    let mut db = state.db.lock().map_err(|_| IpcError::internal("state lock poisoned"))?;
    let entries = db.audits.entry(run_id).or_default();
    let prev = entries.last().and_then(|v| v.get("entrySha256")).and_then(Value::as_str).map(str::to_owned).unwrap_or_else(|| "0".repeat(64));
    let mut entry = json!({
        "seq": entries.len() + 1,
        "at": Utc::now().to_rfc3339(),
        "payloadId": payload_id,
        "provider": provider,
        "decision": decision,
        "bytes": payload_bytes.len(),
        "payloadSha256": format!("{:x}", Sha256::digest(&payload_bytes)),
        "prevEntrySha256": prev
    });
    let hash = sha256(&entry)?;
    entry["entrySha256"] = json!(hash);
    entries.push(entry.clone());
    state.persist(&db)?;
    Ok(entry)
}
fn verify(entries: &[Value]) -> Value {
    let mut previous = "0".repeat(64);
    for (index, entry) in entries.iter().enumerate() {
        let seq = entry.get("seq").and_then(Value::as_u64);
        if seq != Some(index as u64 + 1) || entry.get("prevEntrySha256").and_then(Value::as_str) != Some(previous.as_str()) {
            return json!({"chain":{"ok":false,"brokenAtSeq":index + 1}});
        }
        let Some(actual) = entry.get("entrySha256").and_then(Value::as_str) else { return json!({"chain":{"ok":false,"brokenAtSeq":index + 1}}); };
        let mut unhashed = entry.clone();
        if let Some(obj) = unhashed.as_object_mut() { obj.remove("entrySha256"); }
        if sha256(&unhashed).ok().as_deref() != Some(actual) { return json!({"chain":{"ok":false,"brokenAtSeq":index + 1}}); }
        previous = actual.to_owned();
    }
    json!({"chain":{"ok":true}})
}

fn classify_boundary(path: &str) -> &'static str {
    let p = path.to_ascii_lowercase();
    if p.contains("cert") || p.contains("identity") || p.contains("auth") || p.contains("keycloak") { "identity" }
    else if p.contains("key") || p.contains("kms") || p.contains("vault") { "keyManagement" }
    else if p.contains("tls") || p.contains("ssl") || p.contains("http") || p.contains("network") { "transport" }
    else { "application" }
}

fn crypto_findings(root: &Path) -> Result<Vec<Value>, IpcError> {
    let root = root.canonicalize().map_err(|e| IpcError::invalid(format!("scan path is unavailable: {e}")))?;
    if !root.is_dir() { return Err(IpcError::invalid("scan path must be a directory")); }
    let mut stack = vec![root.clone()];
    let mut out = Vec::new();
    let mut examined = 0usize;
    while let Some(dir) = stack.pop() {
        let entries = fs::read_dir(&dir).map_err(|e| IpcError::internal(e.to_string()))?;
        for entry in entries {
            let entry = entry.map_err(|e| IpcError::internal(e.to_string()))?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if entry.file_type().map_err(|e| IpcError::internal(e.to_string()))?.is_dir() {
                if !matches!(name.as_str(), ".git" | "node_modules" | "target" | "dist" | ".idea" | ".vscode") { stack.push(path); }
                continue;
            }
            if !entry.file_type().map_err(|e| IpcError::internal(e.to_string()))?.is_file() { continue; }
            let metadata = entry.metadata().map_err(|e| IpcError::internal(e.to_string()))?;
            if metadata.len() > 2_000_000 || examined >= 100_000 { continue; }
            let rel = path.strip_prefix(&root).unwrap_or(&path).to_string_lossy().replace('\\', "/");
            let ext = path.extension().and_then(|x| x.to_str()).unwrap_or("").to_ascii_lowercase();
            let is_manifest = matches!(name.as_str(), "pom.xml" | "build.gradle" | "build.gradle.kts" | "package.json" | "cargo.toml" | "go.mod" | "requirements.txt" | "pyproject.toml");
            if !is_manifest && !matches!(ext.as_str(), "java" | "kt" | "kts" | "scala" | "groovy" | "js" | "jsx" | "ts" | "tsx" | "py" | "go" | "rs" | "c" | "h" | "cc" | "cpp" | "cs" | "php" | "rb" | "swift" | "yaml" | "yml" | "toml" | "xml" | "properties" | "conf" | "config") { continue; }
            examined += 1;
            let Ok(bytes) = fs::read(&path) else { continue; };
            let text = String::from_utf8_lossy(&bytes);
            for (line_idx, line) in text.lines().enumerate() {
                let l = line.to_ascii_lowercase();
                let rules: &[(&str, &[&str], &str, &str)] = &[
                    ("RSA", &["rsa", "rsaprivatekey", "rsapublickey", "rsa/"], "Asymmetric", "Evaluate hybrid ML-KEM key establishment and retain RSA only during an explicit compatibility phase."),
                    ("ECDSA/ECDH", &["ecdsa", "ecdh", "ellipticcurve", "secp256", "prime256v1", "x25519"], "Asymmetric", "Evaluate hybrid ML-KEM for key establishment and ML-DSA for signatures; preserve classical fallback only under downgrade controls."),
                    ("DSA", &["dsa", "dss"], "Signature", "Plan an ML-DSA signature transition with certificate and verifier interoperability testing."),
                    ("SHA-1", &["sha1", "sha-1"], "Hash", "Review algorithm policy and replace legacy signature/hash usage with an approved modern construction; PQC is not a drop-in hash replacement."),
                    ("ML-KEM/ML-DSA", &["ml-kem", "mlkem", "kyber", "ml-dsa", "mldsa", "dilithium"], "Post-quantum", "Validate provider, parameter set, wire encoding, and interoperability against your approved standard."),
                ];
                for (algorithm, terms, kind, recommendation) in rules {
                    let matches = terms.iter().filter(|term| l.contains(**term)).copied().collect::<Vec<_>>();
                    if !matches.is_empty() {
                        out.push(json!({"id":format!("{}:{}",rel,line_idx+1),"path":rel,"line":line_idx+1,"algorithm":algorithm,"kind":kind,"boundary":classify_boundary(&rel),"evidence":format!("matched marker(s): {}",matches.join(", ")),"confidence":"heuristic","verified":false,"recommendation":recommendation}));
                    }
                }
            }
        }
    }
    Ok(out)
}

fn score_readiness(run_id: &str, findings: &[Value]) -> Value {
    let classic = findings.iter().filter(|f| f["kind"] != "Post-quantum").count();
    let pq = findings.iter().filter(|f| f["kind"] == "Post-quantum").count();
    // Source heuristics provide neither a complete inventory denominator nor proof of migration.
    let coverage = 0.0;
    let migration = 0.0;
    let by_boundary = ["application", "identity", "keyManagement", "transport"].iter().map(|b| ((*b).to_owned(), json!(0))).collect::<serde_json::Map<String, Value>>();
    let findings_by_boundary = ["application", "identity", "keyManagement", "transport"].iter().map(|b| ((*b).to_owned(), json!(findings.iter().filter(|f| f["boundary"] == *b).count()))).collect::<serde_json::Map<String, Value>>();
    json!({"runId":run_id,"overall":0,"computedAt":Utc::now().to_rfc3339(),"canaryLeaks":0,"byBoundary":by_boundary,"findingsByBoundary":findings_by_boundary,"coveragePct":coverage,"migrationCompletenessPct":migration,"downgradeResistancePct":0,"regressions":[],"configured":false,"scoreStatus":"insufficient-evidence","inventoryPresent":!findings.is_empty(),"inventoryCount":findings.len(),"classicalFindings":classic,"postQuantumFindings":pq,"limitations":"No complete asset denominator, dependency-resolved inventory, certificate-chain evidence, live handshake checks, or downgrade-resistance tests. Zeroes mean unmeasured, not passed."})
}

/// Stateful local commands. Inventory is heuristic evidence, never a cryptographic proof.
pub fn dispatch(state: &CoreState, name: &str, args: Value) -> Result<Value, IpcError> {
    match name {
        "egress.record" => record_audit(state, &args),
        "crypto.scan" => {
            let run_id = required_run_id(&args)?.to_owned();
            let scan_path = args.get("path").and_then(Value::as_str).filter(|s| !s.trim().is_empty()).ok_or_else(|| IpcError::invalid("path must be a non-empty directory path"))?;
            let findings = crypto_findings(Path::new(scan_path))?;
            let mut db = state.db.lock().map_err(|_| IpcError::internal("state lock poisoned"))?;
            db.inventories.insert(run_id.clone(), findings.clone());
            let plan = json!({"runId":run_id,"generatedAt":Utc::now().to_rfc3339(),"automaticallyApplied":false,"items":findings.iter().filter(|f| f["kind"] != "Post-quantum").map(|f| json!({"findingId":f["id"],"sourceAlgorithm":f["algorithm"],"recommendation":f["recommendation"],"phases":["Inventory and confirm usage","Prototype hybrid transition","Test interoperability and downgrade resistance","Roll out under monitored compatibility policy"]})).collect::<Vec<_>>()});
            db.migration_plans.insert(run_id, plan);
            state.persist(&db)?;
            Ok(json!({"findings":findings,"count":findings.len(),"confidence":"heuristic","sourceContentLeavesDevice":true}))
        }
        "crypto.inventory" => {
            let run_id = required_run_id(&args)?;
            let db = state.db.lock().map_err(|_| IpcError::internal("state lock poisoned"))?;
            Ok(json!({"runId":run_id,"findings":db.inventories.get(run_id).cloned().unwrap_or_default()}))
        }
        "crypto.migrationPlan" => {
            let run_id = required_run_id(&args)?;
            let db = state.db.lock().map_err(|_| IpcError::internal("state lock poisoned"))?;
            Ok(db.migration_plans.get(run_id).cloned().unwrap_or_else(|| json!({"runId":run_id,"generatedAt":Utc::now().to_rfc3339(),"automaticallyApplied":false,"items":[]})))
        }
        "egress.audit" => {
            let run_id = required_run_id(&args)?;
            let from = args.get("fromSeq").and_then(Value::as_u64).unwrap_or(1);
            if from < 1 { return Err(IpcError::invalid("fromSeq must be an integer >= 1")); }
            let db = state.db.lock().map_err(|_| IpcError::internal("state lock poisoned"))?;
            Ok(json!(db.audits.get(run_id).cloned().unwrap_or_default().into_iter().filter(|e| e["seq"].as_u64().unwrap_or(0) >= from).collect::<Vec<_>>()))
        }
        "egress.verify" => {
            let run_id = required_run_id(&args)?;
            let db = state.db.lock().map_err(|_| IpcError::internal("state lock poisoned"))?;
            let entries = db.audits.get(run_id).cloned().unwrap_or_default();
            let mut result = verify(&entries);
            result["degraded"] = json!(false);
            result["unpersistedCount"] = json!(0);
            result["lastSeq"] = json!(entries.len());
            Ok(result)
        }
        "patch.list" => {
            let run_id = required_run_id(&args)?;
            let db = state.db.lock().map_err(|_| IpcError::internal("state lock poisoned"))?;
            Ok(json!(db.patches.get(run_id).cloned().unwrap_or_default()))
        }
        "patch.upsert" => {
            let run_id = required_run_id(&args)?.to_owned();
            let patch = args.get("patch").filter(|p| p.get("id").and_then(Value::as_str).is_some()).cloned().ok_or_else(|| IpcError::invalid("patch with string id is required"))?;
            let mut db = state.db.lock().map_err(|_| IpcError::internal("state lock poisoned"))?;
            let patches = db.patches.entry(run_id).or_default();
            let id = patch["id"].as_str().unwrap();
            if let Some(index) = patches.iter().position(|p| p["id"].as_str() == Some(id)) { patches[index] = patch.clone(); } else { patches.push(patch.clone()); }
            state.persist(&db)?;
            Ok(patch)
        }
        "policy.get" => {
            let db = state.db.lock().map_err(|_| IpcError::internal("state lock poisoned"))?;
            Ok(db.policy.clone().unwrap_or_else(|| json!({"version":"unconfigured","rules":[]})))
        }
        "policy.set" => {
            let policy = args.get("policy").filter(|p| p.get("version").and_then(Value::as_str).is_some() && p.get("rules").and_then(Value::as_array).is_some()).cloned().ok_or_else(|| IpcError::invalid("policy with version and rules array is required"))?;
            let mut db = state.db.lock().map_err(|_| IpcError::internal("state lock poisoned"))?;
            db.policy = Some(policy.clone());
            state.persist(&db)?;
            Ok(policy)
        }
        "readiness.get" => {
            let run_id = required_run_id(&args)?;
            let db = state.db.lock().map_err(|_| IpcError::internal("state lock poisoned"))?;
            Ok(score_readiness(run_id, db.inventories.get(run_id).map(Vec::as_slice).unwrap_or(&[])))
        }
        _ => Err(IpcError::not_found(name)),
    }
}

pub fn default_state_path() -> PathBuf {
    if let Some(path) = std::env::var_os("JVMAI_STATE_FILE") { return PathBuf::from(path); }
    let base = std::env::var_os("LOCALAPPDATA").map(PathBuf::from).or_else(|| std::env::var_os("XDG_DATA_HOME").map(PathBuf::from)).or_else(|| std::env::var_os("HOME").map(|p| Path::new(&p).join(".local/share"))).unwrap_or_else(std::env::temp_dir);
    base.join("jvmai").join("state.json")
}

