use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm, Key, Nonce};
use forgewitness::*;
use rand::RngCore;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}
fn req(args: &[String], name: &str) -> Result<String, String> {
    arg(args, name).ok_or_else(|| format!("missing {name}"))
}
fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

#[derive(Serialize, Deserialize, Clone)]
struct User { name: String, role: String, token_hash: String, #[serde(default)] revoked: bool }
fn load_users(p: &Path) -> Result<Vec<User>, String> {
    if !p.exists() { return Ok(vec![]); }
    serde_json::from_str(&std::fs::read_to_string(p).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

struct State {
    db: Mutex<Connection>,
    users_path: PathBuf,
    ui: bool,
    key: Option<[u8; 32]>,
    retention: (i64, i64, i64), // raw, parsed, verdict days
}
fn evidence_key(db_path: &Path) -> Result<Option<[u8; 32]>, String> {
    if let Ok(hexkey) = std::env::var("FORGEWITNESS_EVIDENCE_KEY") {
        let bytes = hex::decode(hexkey.trim()).map_err(|_| "evidence key env not hex")?;
        if bytes.len() != 32 { return Err("evidence key must be 32 bytes hex".into()); }
        let mut k = [0u8; 32]; k.copy_from_slice(&bytes); return Ok(Some(k));
    }
    if let Ok(path) = std::env::var("FORGEWITNESS_EVIDENCE_KEY_FILE") {
        let kp = PathBuf::from(&path);
        // Never key beside DB by default (A2).
        if kp.parent() == db_path.parent() {
            return Err("evidence key file must not sit beside the database".into());
        }
        let hexkey = std::fs::read_to_string(&kp).map_err(|e| e.to_string())?;
        let bytes = hex::decode(hexkey.trim()).map_err(|_| "evidence key file not hex")?;
        if bytes.len() != 32 { return Err("evidence key must be 32 bytes hex".into()); }
        let mut k = [0u8; 32]; k.copy_from_slice(&bytes); return Ok(Some(k));
    }
    Ok(None) // vault unavailable -> refuse evidence storage (fail closed)
}
fn encrypt(key: &[u8; 32], plain: &str) -> String {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ct = cipher.encrypt(Nonce::from_slice(&nonce), plain.as_bytes()).unwrap();
    format!("{}:{}", hex::encode(nonce), hex::encode(ct))
}
fn decrypt(key: &[u8; 32], stored: &str) -> Result<String, String> {
    let (n, c) = stored.split_once(':').ok_or("bad ciphertext")?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let pt = cipher.decrypt(Nonce::from_slice(&hex::decode(n).map_err(|e| e.to_string())?),
        hex::decode(c).map_err(|e| e.to_string())?.as_slice()).map_err(|_| "decrypt failed")?;
    String::from_utf8(pt).map_err(|e| e.to_string())
}
fn audit(st: &State, actor: &str, action: &str, detail: &str) {
    // Detail must never contain secrets/raw samples; callers pass ids only.
    let db = st.db.lock().unwrap();
    let _ = db.execute("INSERT INTO audit(ts,actor,action,detail) VALUES(?1,?2,?3,?4)",
        params![now(), actor, action, redact(detail)]);
}
fn role_allowed(role: &str, action: &str) -> bool {
    match action {
        "read" => matches!(role, "admin" | "operator" | "viewer" | "adapter"),
        "pack_write" => matches!(role, "admin" | "operator"),
        "run_create" => matches!(role, "admin" | "operator" | "adapter"),
        "raw_evidence" => matches!(role, "admin" | "operator"),
        "gate_ack" => matches!(role, "admin" | "operator"),
        "admin" => role == "admin",
        _ => false,
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match run(&args) {
        Ok(s) => { print!("{s}"); ExitCode::SUCCESS }
        Err(e) => { eprintln!("error: {e}"); ExitCode::FAILURE }
    }
}
fn run(args: &[String]) -> Result<String, String> {
    match args.get(1).map(|s| s.as_str()) {
        Some("catalogue") => Ok(format!("{}\n", canonical(&json!(catalogue())))),
        Some("user-add") => {
            let path = PathBuf::from(req(args, "--users")?);
            let name = req(args, "--name")?;
            let role = req(args, "--role")?;
            if !matches!(role.as_str(), "admin" | "operator" | "viewer" | "adapter") {
                return Err("role admin|operator|viewer|adapter".into());
            }
            let env_name = req(args, "--token-env")?;
            let token = std::env::var(&env_name).map_err(|_| format!("env {env_name} not set"))?;
            if token.len() < 12 { return Err("token too short".into()); }
            let mut users = load_users(&path)?;
            users.retain(|u| u.name != name);
            users.push(User { name: name.clone(), role: role.clone(), token_hash: sha256_hex(&token), revoked: false });
            if let Some(parent) = path.parent() { std::fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
            std::fs::write(&path, serde_json::to_string_pretty(&users).unwrap()).map_err(|e| e.to_string())?;
            Ok(format!("user {name} role={role} token hashed stored\n"))
        }
        Some("serve") => serve(args),
        _ => Err("usage: forgewitness catalogue|user-add --users F --name N --role R --token-env VAR|serve [--bind 127.0.0.1:8791] --users F --db F [--no-ui]".into()),
    }
}
fn serve(args: &[String]) -> Result<String, String> {
    let bind = arg(args, "--bind").unwrap_or_else(|| "127.0.0.1:8791".into());
    let users_path = PathBuf::from(req(args, "--users")?);
    let db_path = PathBuf::from(req(args, "--db")?);
    if let Some(parent) = db_path.parent() { std::fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
    let conn = Connection::open(&db_path).map_err(|e| e.to_string())?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE IF NOT EXISTS packs(id TEXT PRIMARY KEY,name TEXT,version INTEGER,hash TEXT,doc TEXT,created INTEGER,actor TEXT);
         CREATE TABLE IF NOT EXISTS runs(id TEXT PRIMARY KEY,idempotency_key TEXT UNIQUE,pack_id TEXT,pack_hash TEXT,stage TEXT,device TEXT,correlation TEXT,overall TEXT,status TEXT,doc TEXT,created INTEGER,actor TEXT);
         CREATE TABLE IF NOT EXISTS evidence(run_id TEXT,check_name TEXT,hash TEXT,redacted_enc TEXT,parsed TEXT,verdict TEXT,created INTEGER);
         CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER,actor TEXT,action TEXT,detail TEXT);",
    ).map_err(|e| e.to_string())?;
    let retention = (
        std::env::var("FORGEWITNESS_RETENTION_RAW_DAYS").ok().and_then(|v| v.parse().ok()).unwrap_or(30),
        std::env::var("FORGEWITNESS_RETENTION_PARSED_DAYS").ok().and_then(|v| v.parse().ok()).unwrap_or(90),
        std::env::var("FORGEWITNESS_RETENTION_VERDICT_DAYS").ok().and_then(|v| v.parse().ok()).unwrap_or(365),
    );
    let st = State { db: Mutex::new(conn), users_path, ui: !args.iter().any(|a| a == "--no-ui"),
                     key: evidence_key(&db_path)?, retention };
    let listener = TcpListener::bind(&bind).map_err(|e| e.to_string())?;
    eprintln!("forgewitness serve {bind} contract={CONTRACT} tier={TIER} ui={} evidence_key={}",
        st.ui, if st.key.is_some() { "configured" } else { "UNAVAILABLE-fail-closed" });
    for stream in listener.incoming() {
        let mut stream = match stream { Ok(s) => s, Err(_) => continue };
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf);
                    if let Some(pos) = text.find("\r\n\r\n") {
                        let want: usize = text[..pos].lines()
                            .find_map(|l| l.split_once(':').filter(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                                .and_then(|(_, v)| v.trim().parse().ok())).unwrap_or(0);
                        if buf.len() >= pos + 4 + want { break; }
                    }
                    if buf.len() > 2_000_000 { break; }
                }
                Err(_) => break,
            }
        }
        let text = String::from_utf8_lossy(&buf).to_string();
        let (status, ctype, body) = handle(&st, &text);
        let reason = match status { 200 => "OK", 201 => "Created", 400 => "Bad Request",
            401 => "Unauthorized", 403 => "Forbidden", 404 => "Not Found", 409 => "Conflict", _ => "Error" };
        let _ = write!(stream, "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n{body}", body.len());
    }
    Ok(String::new())
}
type Resp = (u16, &'static str, String);
fn jresp(status: u16, v: Value) -> Resp { (status, "application/json", canonical(&v)) }
fn err(status: u16, msg: &str) -> Resp { jresp(status, json!({"error": redact(msg)})) }

fn handle(st: &State, text: &str) -> Resp {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or("/");
    let mut headers: std::collections::BTreeMap<String, String> = Default::default();
    let mut body = String::new();
    let mut in_body = false;
    for line in lines {
        if in_body { body.push_str(line); continue; }
        if line.is_empty() { in_body = true; continue; }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_lowercase(), v.trim().to_string());
        }
    }
    // DNS-rebinding + CSRF defence (family pattern)
    let host = headers.get("host").cloned().unwrap_or_default();
    let host_name = host.split(':').next().unwrap_or("");
    if !matches!(host_name, "127.0.0.1" | "localhost" | "[::1]") {
        audit(st, "anonymous", "rebinding-denied", &host);
        return err(403, "host not allowed");
    }
    if let Some(origin) = headers.get("origin") {
        if origin != &format!("http://{host}") && origin != &format!("https://{host}") {
            audit(st, "anonymous", "csrf-denied", origin);
            return err(403, "origin not allowed");
        }
    }
    if method == "GET" && (path == "/" || path == "/index.html") {
        if !st.ui { return err(404, "ui disabled (--no-ui)"); }
        return (200, "text/html; charset=utf-8", GUI.to_string());
    }
    if method == "GET" && path == "/api/health" {
        return jresp(200, json!({"status":"ok","contract":CONTRACT,"tier":TIER,
            "catalogue_version":CATALOGUE_VERSION,"engine_version":ENGINE_VERSION,
            "evidence_key_configured": st.key.is_some(),
            "retention_days":{"raw":st.retention.0,"parsed":st.retention.1,"verdicts":st.retention.2},
            "device_contact":"none-m1"}));
    }
    let body_v: Value = if body.trim().is_empty() { json!({}) }
        else { match serde_json::from_str(&body) { Ok(v) => v, Err(e) => return err(400, &format!("bad json: {e}")) } };
    // Auth: Bearer token, hashed compare. Login only validates.
    let token = headers.get("authorization").and_then(|h| h.strip_prefix("Bearer ")).unwrap_or("")
        .to_string();
    let users = load_users(&st.users_path).unwrap_or_default();
    let user = users.iter().find(|u| !u.revoked && u.token_hash == sha256_hex(&token)).cloned();
    if method == "POST" && path == "/api/login" {
        return match user {
            Some(u) => { audit(st, &u.name, "login", &u.role);
                         jresp(200, json!({"name":u.name,"role":u.role,"contract":CONTRACT,"tier":TIER})) }
            None => err(401, "invalid token"),
        };
    }
    let user = match user { Some(u) => u, None => return err(401, "authentication required") };
    let need = |action: &str| -> Result<(), Resp> {
        if role_allowed(&user.role, action) { Ok(()) } else { Err(err(403, "role not allowed")) }
    };
    let seg: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method, seg.as_slice()) {
        ("GET", ["api", "openapi.json"]) => jresp(200, openapi()),
        ("GET", ["api", "catalogue"]) => {
            if let Err(r) = need("read") { return r; }
            jresp(200, json!({"contract":CONTRACT,"catalogue_version":CATALOGUE_VERSION,"entries":catalogue()}))
        }
        ("POST", ["api", "packs", "validate"]) => {
            if let Err(r) = need("pack_write") { return r; }
            match validate_pack(&body_v) {
                Ok(n) => jresp(200, json!({"valid":true,"hash":pack_hash(&n),"pack":n})),
                Err(e) => err(400, &e),
            }
        }
        ("POST", ["api", "packs", "test-sample"]) => {
            if let Err(r) = need("pack_write") { return r; }
            test_sample(&body_v)
        }
        ("GET", ["api", "packs"]) => {
            if let Err(r) = need("read") { return r; }
            let db = st.db.lock().unwrap();
            let mut stmt = db.prepare("SELECT id,name,version,hash,created,actor FROM packs ORDER BY created").unwrap();
            let rows = stmt.query_map([], |r| Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,
                "version":r.get::<_,i64>(2)?,"hash":r.get::<_,String>(3)?,"created":r.get::<_,i64>(4)?,"actor":r.get::<_,String>(5)?})))
                .unwrap().filter_map(|r| r.ok()).collect::<Vec<_>>();
            jresp(200, json!({"packs":rows,"tier":TIER}))
        }
        ("POST", ["api", "packs"]) => {
            if let Err(r) = need("pack_write") { return r; }
            let normalized = match validate_pack(&body_v) { Ok(n) => n, Err(e) => return err(400, &e) };
            let hash = pack_hash(&normalized);
            let name = normalized["name"].as_str().unwrap().to_string();
            let db = st.db.lock().unwrap();
            let version: i64 = db.query_row("SELECT COALESCE(MAX(version),0)+1 FROM packs WHERE name=?1",
                params![name], |r| r.get(0)).unwrap_or(1);
            let id = format!("pack-{}-v{}", &hash[..12], version);
            match db.execute("INSERT INTO packs(id,name,version,hash,doc,created,actor) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![id, name, version, hash, canonical(&normalized), now(), user.name]) {
                Ok(_) => { drop(db); audit(st, &user.name, "pack-publish", &id);
                           jresp(201, json!({"id":id,"version":version,"hash":hash,"tier":TIER})) }
                Err(e) => err(409, &e.to_string()),
            }
        }
        ("GET", ["api", "packs", id]) => {
            if let Err(r) = need("read") { return r; }
            let db = st.db.lock().unwrap();
            match db.query_row("SELECT doc,hash,version FROM packs WHERE id=?1", params![id],
                |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,i64>(2)?))) {
                Ok((doc, hash, version)) => jresp(200, json!({"id":id,"hash":hash,"version":version,
                    "pack":serde_json::from_str::<Value>(&doc).unwrap()})),
                Err(_) => err(404, "pack not found"),
            }
        }
        ("POST", ["api", "check-runs"]) => {
            if let Err(r) = need("run_create") { return r; }
            create_run(st, &user, &body_v)
        }
        ("GET", ["api", "check-runs"]) => {
            if let Err(r) = need("read") { return r; }
            let db = st.db.lock().unwrap();
            let mut stmt = db.prepare("SELECT id,pack_id,stage,device,overall,status,created FROM runs ORDER BY created").unwrap();
            let rows = stmt.query_map([], |r| Ok(json!({"id":r.get::<_,String>(0)?,"pack_id":r.get::<_,String>(1)?,
                "stage":r.get::<_,String>(2)?,"device":r.get::<_,String>(3)?,"overall":r.get::<_,String>(4)?,
                "status":r.get::<_,String>(5)?,"created":r.get::<_,i64>(6)?})))
                .unwrap().filter_map(|r| r.ok()).collect::<Vec<_>>();
            jresp(200, json!({"runs":rows,"tier":TIER}))
        }
        ("GET", ["api", "check-runs", id]) => {
            if let Err(r) = need("read") { return r; }
            match load_run(st, id) { Some(doc) => jresp(200, doc), None => err(404, "run not found") }
        }
        ("GET", ["api", "check-runs", id, "compare"]) => {
            if let Err(r) = need("read") { return r; }
            match load_run(st, id) {
                Some(doc) => {
                    let rows: Vec<Value> = doc["results"].as_array().cloned().unwrap_or_default().iter().map(|r| json!({
                        "check":r["name"],"verdict":r["verdict"],"expected":r["expected"],"actual":r["actual"]})).collect();
                    jresp(200, json!({"run_id":id,"overall":doc["overall"],"rows":rows}))
                }
                None => err(404, "run not found"),
            }
        }
        ("GET", ["api", "check-runs", id, "evidence"]) => {
            if let Err(r) = need("read") { return r; }
            let raw_ok = role_allowed(&user.role, "raw_evidence");
            let db = st.db.lock().unwrap();
            let mut stmt = db.prepare("SELECT check_name,hash,redacted_enc,parsed,verdict FROM evidence WHERE run_id=?1").unwrap();
            let rows = stmt.query_map(params![id], |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?,
                r.get::<_,String>(2)?, r.get::<_,String>(3)?, r.get::<_,String>(4)?)))
                .unwrap().filter_map(|r| r.ok()).collect::<Vec<_>>();
            if rows.is_empty() { return err(404, "no evidence for run"); }
            let out: Vec<Value> = rows.iter().map(|(name, hash, enc, parsed, verdict)| {
                let mut v = json!({"check":name,"evidence_hash":hash,"verdict":verdict,
                    "parsed":serde_json::from_str::<Value>(parsed).unwrap_or(Value::Null)});
                if raw_ok {
                    if let Some(k) = &st.key {
                        v["redacted_sample"] = json!(decrypt(k, enc).unwrap_or_else(|_| "[decrypt failed]".into()));
                    }
                } else {
                    v["redacted_sample"] = json!(null);
                    v["note"] = json!("raw evidence requires operator/admin; adapter/viewer get refs only");
                }
                v
            }).collect();
            drop(stmt);
            drop(db);
            audit(st, &user.name, "evidence-read", id);
            jresp(200, json!({"run_id":id,"evidence":out}))
        }
        ("POST", ["api", "check-runs", id, "cancel"]) => {
            if let Err(r) = need("run_create") { return r; }
            let db = st.db.lock().unwrap();
            let n = db.execute("UPDATE runs SET status='CANCELLED' WHERE id=?1 AND status IN ('QUEUED','RUNNING','CONVERGING','SOAK')",
                params![id]).unwrap_or(0);
            drop(db);
            audit(st, &user.name, "run-cancel", id);
            jresp(200, json!({"id":id,"cancelled":n>0,"note":"completed fixture runs cannot cancel"}))
        }
        ("POST", ["api", "check-runs", id, "gate"]) => {
            if let Err(r) = need("gate_ack") { return r; }
            match load_run(st, id) {
                Some(doc) => {
                    let ack = body_v.get("ack").and_then(|v| v.as_bool()).unwrap_or(false);
                    let action = body_v.get("action").and_then(|v| v.as_str()).unwrap_or("submit");
                    let overall = doc["overall"].as_str().unwrap_or("UNKNOWN");
                    let allowed = gate_allows(overall, ack);
                    audit(st, &user.name, &format!("gate-{action}"), &format!("{id} overall={overall} ack={ack} allowed={allowed}"));
                    jresp(200, json!({"run_id":id,"action":action,"overall":overall,"ack":ack,
                        "allowed":allowed,"rollback_offered": !allowed && action=="complete"}))
                }
                None => err(404, "run not found"),
            }
        }
        ("POST", ["api", "admin", "purge"]) => {
            if let Err(r) = need("admin") { return r; }
            let cutoff = now() - st.retention.2 * 86400;
            let db = st.db.lock().unwrap();
            let n = db.execute("DELETE FROM runs WHERE created<?1", params![cutoff]).unwrap_or(0);
            drop(db);
            audit(st, &user.name, "purge", &format!("runs={n}"));
            jresp(200, json!({"purged_runs":n,"retention_days":st.retention.2}))
        }
        ("GET", ["api", "audit"]) => {
            if let Err(r) = need("admin") { return r; }
            let db = st.db.lock().unwrap();
            let mut stmt = db.prepare("SELECT ts,actor,action,detail FROM audit ORDER BY id DESC LIMIT 200").unwrap();
            let rows = stmt.query_map([], |r| Ok(json!({"ts":r.get::<_,i64>(0)?,"actor":r.get::<_,String>(1)?,
                "action":r.get::<_,String>(2)?,"detail":r.get::<_,String>(3)?})))
                .unwrap().filter_map(|r| r.ok()).collect::<Vec<_>>();
            jresp(200, json!({"audit":rows}))
        }
        _ => err(404, "route not found"),
    }
}
fn load_run(st: &State, id: &str) -> Option<Value> {
    let db = st.db.lock().unwrap();
    db.query_row("SELECT doc FROM runs WHERE id=?1", params![id], |r| r.get::<_, String>(0))
        .ok().and_then(|d| serde_json::from_str(&d).ok())
}
fn test_sample(body_v: &Value) -> Resp {
    // {pack, intent, samples:{check:sample}, pre_samples:{}, selectors:{}}
    let pack = match body_v.get("pack") {
        Some(p) => match validate_pack(p) { Ok(n) => n, Err(e) => return err(400, &e) },
        None => return err(400, "pack required"),
    };
    let intent = match resolve_intent(&pack, body_v.get("intent").unwrap_or(&json!({}))) {
        Ok(i) => i, Err(e) => return err(400, &e),
    };
    let values: Map<String, Value> = intent["values"].as_object().cloned().unwrap_or_default();
    let results = run_checks(&pack, &values, body_v);
    let overall = overall_verdict(&results);
    jresp(200, json!({"tier":TIER,"overall":overall,"counts":counts(&results),
        "defaults_used":intent["defaults_used"],"results":results}))
}
fn run_checks(pack: &Value, values: &Map<String, Value>, body_v: &Value) -> Vec<CheckResult> {
    let samples = body_v.get("samples").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let pre = body_v.get("pre_samples").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let selectors = body_v.get("selectors").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let stage = body_v.get("stage").and_then(|v| v.as_str()).unwrap_or("health");
    pack["checks"].as_array().cloned().unwrap_or_default().iter()
        .filter(|c| {
            let s = c.get("stage").and_then(|v| v.as_str()).unwrap_or("both");
            s == "both" || s == stage || stage == "health"
        })
        .map(|c| {
            let name = c["name"].as_str().unwrap_or("");
            evaluate_check(c, values,
                samples.get(name).and_then(|v| v.as_str()),
                pre.get(name).and_then(|v| v.as_str()),
                selectors.get(name), now())
        }).collect()
}
fn create_run(st: &State, user: &User, body_v: &Value) -> Resp {
    let key = match &st.key {
        Some(k) => k,
        None => return err(409, "evidence key unavailable (vault): refusing run, fail closed"),
    };
    let idem = body_v.get("idempotency_key").and_then(|v| v.as_str()).unwrap_or("");
    if idem.is_empty() { return err(400, "idempotency_key required"); }
    {
        let db = st.db.lock().unwrap();
        if let Ok(doc) = db.query_row("SELECT doc FROM runs WHERE idempotency_key=?1", params![idem],
            |r| r.get::<_, String>(0)) {
            let mut v: Value = serde_json::from_str(&doc).unwrap();
            v["idempotent_replay"] = json!(true);
            return jresp(200, v);
        }
    }
    let pack_id = body_v.get("pack_id").and_then(|v| v.as_str()).unwrap_or("");
    let (pack_doc, stored_hash) = {
        let db = st.db.lock().unwrap();
        match db.query_row("SELECT doc,hash FROM packs WHERE id=?1", params![pack_id],
            |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?))) {
            Ok(x) => x, Err(_) => return err(404, "pack not found"),
        }
    };
    if let Some(h) = body_v.get("pack_hash").and_then(|v| v.as_str()) {
        if h != stored_hash { return err(409, "pack_hash mismatch: approval pin invalid"); }
    }
    let pack: Value = serde_json::from_str(&pack_doc).unwrap();
    let intent = match resolve_intent(&pack, body_v.get("intent").unwrap_or(&json!({}))) {
        Ok(i) => i, Err(e) => return err(400, &e),
    };
    let values: Map<String, Value> = intent["values"].as_object().cloned().unwrap_or_default();
    let stage = body_v.get("stage").and_then(|v| v.as_str()).unwrap_or("health");
    if !matches!(stage, "pre" | "post" | "health") { return err(400, "stage pre|post|health"); }
    // Stale pre baseline = UNKNOWN overall handled via pin check:
    let mut results = run_checks(&pack, &values, body_v);
    if stage == "post" {
        if let Some(pre_id) = body_v.get("pre_run_id").and_then(|v| v.as_str()) {
            match load_run(st, pre_id) {
                Some(pre_doc) => {
                    let age = now() - pre_doc["created"].as_i64().unwrap_or(0);
                    if age > PRE_RUN_TTL_SECS {
                        for r in &mut results { if r.verdict == "PASS" { r.verdict = "UNKNOWN".into(); r.reason = "stale pre baseline".into(); } }
                    }
                }
                None => return err(400, "pre_run_id not found"),
            }
        }
    }
    let overall = overall_verdict(&results);
    let device = body_v.get("device").and_then(|v| v.as_str()).unwrap_or("fixture-device");
    let correlation = body_v.get("correlation").and_then(|v| v.as_str());
    let run_id = format!("run-{}", &sha256_hex(idem)[..16]);
    let pin = approval_pin(pack_id, &stored_hash, &intent,
        body_v.get("pre_run_id").and_then(|v| v.as_str()), device, correlation);
    // Evidence: redacted already in results; encrypt before persist.
    let doc = json!({
        "id": run_id, "contract": CONTRACT, "tier": TIER, "status": "COMPLETED",
        "lifecycle": ["QUEUED","RUNNING","CONVERGING","SOAK","COMPLETED","FAILED","CANCELLED","EXPIRED"],
        "stage": stage, "device": device, "correlation": correlation,
        "pack_id": pack_id, "pack_hash": stored_hash, "approval_pin": pin,
        "intent": intent, "overall": overall, "counts": counts(&results),
        "gate": {"submit_allowed_no_ack": gate_allows(&overall, false),
                 "submit_allowed_with_ack": gate_allows(&overall, true),
                 "complete_allowed_no_ack": gate_allows(&overall, false),
                 "complete_allowed_with_ack": gate_allows(&overall, true),
                 "rollback_offered": overall=="FAIL" || overall=="UNKNOWN"},
        "results": results.iter().map(|r| json!({"name":r.name,"verdict":r.verdict,"on_fail":r.on_fail,
            "command":r.command,"catalogue_id":r.catalogue_id,"expected":r.expected,"actual":r.actual,
            "evidence_hash":r.evidence_hash,"parsed":r.parsed,"reason":r.reason})).collect::<Vec<_>>(),
        "created": now(), "actor": user.name, "run_ttl_secs": RUN_TTL_SECS,
        "idempotent_replay": false,
    });
    {
        let db = st.db.lock().unwrap();
        if let Err(e) = db.execute("INSERT INTO runs(id,idempotency_key,pack_id,pack_hash,stage,device,correlation,overall,status,doc,created,actor) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'COMPLETED',?9,?10,?11)",
            params![run_id, idem, pack_id, stored_hash, stage, device, correlation, overall, canonical(&doc), now(), user.name]) {
            return err(409, &e.to_string());
        }
        for r in &results {
            let _ = db.execute("INSERT INTO evidence(run_id,check_name,hash,redacted_enc,parsed,verdict,created) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![run_id, r.name, r.evidence_hash, encrypt(key, &r.redacted_sample),
                        canonical(&r.parsed.clone().unwrap_or(Value::Null)), r.verdict, now()]);
        }
    }
    audit(st, &user.name, "run-create", &format!("{run_id} pack={pack_id} overall={overall}"));
    jresp(201, doc)
}
const GUI: &str = include_str!("gui.html");
