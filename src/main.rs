use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm, Key, Nonce};
use forgewitness::collect::*;
use forgewitness::*;
use rand::RngCore;
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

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
    breaker_threshold: i64,
    breaker_cooldown_secs: i64,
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
        "gate_ack" => matches!(role, "admin" | "operator"), // E1: ack bound to ForgeCTM approver/SoD; adapter never acks
        "gate_evaluate" => matches!(role, "admin" | "operator" | "viewer" | "adapter"),
        "evidence_refs" => matches!(role, "admin" | "operator" | "viewer" | "adapter"),
        "device_write" => matches!(role, "admin" | "operator"),
        "enroll" => matches!(role, "admin" | "operator"), // explicit audited operator action (A6); adapter/viewer never
        "collection_create" => matches!(role, "admin" | "operator" | "adapter"),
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
         CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER,actor TEXT,action TEXT,detail TEXT);
         CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,name TEXT UNIQUE,host TEXT,port INTEGER,vendor TEXT,credential_ref TEXT,host_key_fingerprint TEXT,host_key_status TEXT,created INTEGER,updated INTEGER,actor TEXT);
         CREATE TABLE IF NOT EXISTS snapshots(id TEXT PRIMARY KEY,run_id TEXT,device_id TEXT,device TEXT,stage TEXT,overall TEXT,doc TEXT,created INTEGER,actor TEXT);
         CREATE TABLE IF NOT EXISTS credential_state(credential_ref TEXT PRIMARY KEY,failures INTEGER,cooldown_until INTEGER,last_error TEXT,updated INTEGER);
         CREATE TABLE IF NOT EXISTS run_control(run_id TEXT PRIMARY KEY,cancel INTEGER);",
    ).map_err(|e| e.to_string())?;
    let retention = (
        std::env::var("FORGEWITNESS_RETENTION_RAW_DAYS").ok().and_then(|v| v.parse().ok()).unwrap_or(30),
        std::env::var("FORGEWITNESS_RETENTION_PARSED_DAYS").ok().and_then(|v| v.parse().ok()).unwrap_or(90),
        std::env::var("FORGEWITNESS_RETENTION_VERDICT_DAYS").ok().and_then(|v| v.parse().ok()).unwrap_or(365),
    );
    let st = Arc::new(State { db: Mutex::new(conn), users_path, ui: !args.iter().any(|a| a == "--no-ui"),
                     key: evidence_key(&db_path)?, retention,
                     breaker_threshold: std::env::var("FORGEWITNESS_CRED_BREAKER_THRESHOLD").ok()
                         .and_then(|v| v.parse().ok()).unwrap_or(3),
                     breaker_cooldown_secs: std::env::var("FORGEWITNESS_CRED_BREAKER_COOLDOWN_SECS").ok()
                         .and_then(|v| v.parse().ok()).unwrap_or(300) });
    let listener = TcpListener::bind(&bind).map_err(|e| e.to_string())?;
    eprintln!("forgewitness {VERSION} serve {bind} contract={CONTRACT} tier={TIER} ui={} evidence_key={}",
        st.ui, if st.key.is_some() { "configured" } else { "UNAVAILABLE-fail-closed" });
    for stream in listener.incoming() {
        let mut stream = match stream { Ok(s) => s, Err(_) => continue };
        let st = Arc::clone(&st);
        std::thread::spawn(move || {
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
        });
    }
    Ok(String::new())
}
type Resp = (u16, &'static str, String);
fn jresp(status: u16, v: Value) -> Resp { (status, "application/json", canonical(&v)) }
fn err(status: u16, msg: &str) -> Resp { jresp(status, json!({"error": redact(msg)})) }

fn handle(st: &Arc<State>, text: &str) -> Resp {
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
        return jresp(200, json!({"status":"ok","version":VERSION,"contract":CONTRACT,"tier":TIER,
            "catalogue_version":CATALOGUE_VERSION,"engine_version":ENGINE_VERSION,
            "evidence_key_configured": st.key.is_some(),
            "retention_days":{"raw":st.retention.0,"parsed":st.retention.1,"verdicts":st.retention.2},
            "adapter":{"contract":CONTRACT,"actor_role":"adapter","can":["create/read own runs","evaluate gate without ack","evidence refs only"],"cannot":["publish packs","read raw evidence","enroll host keys","ack warnings"],"tier":"mock/fixture/fake-ssh proven; no real ForgeCTM/device verified"},
            "device_contact":"ssh-catalogue-only; M4 proven vs mock/fixture/fake ssh shim, no real device verified","catalogue_entries":catalogue().len(),"vendors":VENDORS,"ssh_transport":"system-openssh-strict-hostkey"}));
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
        // ---- M3: seeded whole-router packs + YAML authoring ----
        ("GET", ["api", "packs", "seeded"]) => {
            if let Err(r) = need("read") { return r; }
            jresp(200, seeded::seeded_catalogue())
        }
        ("POST", ["api", "packs", "seeded", vendor]) => {
            if let Err(r) = need("pack_write") { return r; }
            let pack = match seeded::whole_router_pack(vendor) {
                Some(p) => p, None => return err(404, "unknown vendor (eos|iosxe|junos|fortios)"),
            };
            let normalized = match validate_pack(&pack) { Ok(n) => n, Err(e) => return err(500, &e) };
            let hash = pack_hash(&normalized);
            // Idempotent seeding: same hash already published -> return it.
            {
                let db = st.db.lock().unwrap();
                if let Ok((id, version)) = db.query_row(
                    "SELECT id,version FROM packs WHERE hash=?1", params![hash],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))) {
                    return jresp(200, json!({"id": id, "version": version, "hash": hash,
                        "vendor": vendor, "seeded": true, "already_seeded": true,
                        "checks": normalized["checks"].as_array().map(|a| a.len()),
                        "services": seeded::SERVICES, "tier": TIER}));
                }
            }
            let name = normalized["name"].as_str().unwrap().to_string();
            let db = st.db.lock().unwrap();
            let version: i64 = db.query_row("SELECT COALESCE(MAX(version),0)+1 FROM packs WHERE name=?1",
                params![name], |r| r.get(0)).unwrap_or(1);
            let id = format!("pack-{}-v{}", &hash[..12], version);
            match db.execute("INSERT INTO packs(id,name,version,hash,doc,created,actor) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![id, name, version, hash, canonical(&normalized), now(), user.name]) {
                Ok(_) => { drop(db); audit(st, &user.name, "pack-seed-whole-router",
                               &format!("{id} vendor={vendor}"));
                           jresp(201, json!({"id": id, "version": version, "hash": hash,
                               "vendor": vendor, "seeded": true, "already_seeded": false,
                               "checks": normalized["checks"].as_array().map(|a| a.len()),
                               "services": seeded::SERVICES, "tier": TIER})) }
                Err(e) => err(409, &e.to_string()),
            }
        }
        ("POST", ["api", "packs", "validate-yaml"]) => {
            if let Err(r) = need("pack_write") { return r; }
            let text = body_v.get("yaml").and_then(|v| v.as_str()).unwrap_or("");
            match pack_from_yaml(text).and_then(|p| validate_pack(&p)) {
                Ok(n) => jresp(200, json!({"valid": true, "hash": pack_hash(&n), "pack": n})),
                Err(e) => err(400, &e),
            }
        }
        ("POST", ["api", "packs", "import-yaml"]) => {
            if let Err(r) = need("pack_write") { return r; }
            let text = body_v.get("yaml").and_then(|v| v.as_str()).unwrap_or("");
            let parsed = match pack_from_yaml(text) { Ok(p) => p, Err(e) => return err(400, &e) };
            let normalized = match validate_pack(&parsed) { Ok(n) => n, Err(e) => return err(400, &e) };
            let hash = pack_hash(&normalized);
            let name = normalized["name"].as_str().unwrap().to_string();
            let db = st.db.lock().unwrap();
            let version: i64 = db.query_row("SELECT COALESCE(MAX(version),0)+1 FROM packs WHERE name=?1",
                params![name], |r| r.get(0)).unwrap_or(1);
            let id = format!("pack-{}-v{}", &hash[..12], version);
            match db.execute("INSERT INTO packs(id,name,version,hash,doc,created,actor) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![id, name, version, hash, canonical(&normalized), now(), user.name]) {
                Ok(_) => { drop(db); audit(st, &user.name, "pack-import-yaml", &id);
                           jresp(201, json!({"id": id, "version": version, "hash": hash, "tier": TIER})) }
                Err(e) => err(409, &e.to_string()),
            }
        }
        ("GET", ["api", "packs", id, "export-yaml"]) => {
            if let Err(r) = need("read") { return r; }
            let doc = {
                let db = st.db.lock().unwrap();
                db.query_row("SELECT doc FROM packs WHERE id=?1", params![id],
                    |r| r.get::<_, String>(0)).ok()
            };
            match doc {
                Some(doc) => {
                    let pack: Value = serde_json::from_str(&doc).unwrap();
                    audit(st, &user.name, "pack-export-yaml", id);
                    match pack_to_yaml(&pack) {
                        Ok(y) => (200, "text/yaml; charset=utf-8", y),
                        Err(e) => err(500, &e),
                    }
                }
                None => err(404, "pack not found"),
            }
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
            match load_run(st, id) {
                Some(doc) if adapter_may_access(&user, &doc) => jresp(200, doc),
                Some(_) => err(403, "adapter actor may read only its own runs"),
                None => err(404, "run not found") }
        }
        ("GET", ["api", "check-runs", id, "compare"]) => {
            if let Err(r) = need("read") { return r; }
            match load_run(st, id) {
                Some(doc) if !adapter_may_access(&user, &doc) =>
                    err(403, "adapter actor may read only its own runs"),
                Some(doc) => {
                    let post = doc["results"].as_array().cloned().unwrap_or_default();
                    let pre_id = doc["approval_pin"]["pre_run_id"].as_str()
                        .or_else(|| doc["pre_run_id"].as_str());
                    let pre = pre_id.and_then(|pid| load_run(st, pid))
                        .and_then(|d| d["results"].as_array().cloned()).unwrap_or_default();
                    let rows = compare_snapshots(&pre, &post);
                    jresp(200, json!({"run_id":id,"pre_run_id":pre_id,"post_run_id":id,
                        "overall":doc["overall"],"compare_overall":compare_overall(&rows),
                        "columns":["pre","expected","post"],"rows":rows,"tier":TIER}))
                }
                None => err(404, "run not found"),
            }
        }
        ("GET", ["api", "check-runs", id, "evidence"]) => {
            if let Err(r) = need("evidence_refs") { return r; }
            if user.role == "adapter" {
                match load_run(st, id) {
                    Some(doc) if adapter_may_access(&user, &doc) => {}
                    Some(_) => return err(403, "adapter actor may read only its own runs"),
                    None => return err(404, "run not found"),
                }
            }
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
            if user.role == "adapter" {
                match load_run(st, id) {
                    Some(doc) if adapter_may_access(&user, &doc) => {}
                    Some(_) => return err(403, "adapter actor may cancel only its own runs"),
                    None => return err(404, "run not found"),
                }
            }
            let db = st.db.lock().unwrap();
            let _ = db.execute("INSERT INTO run_control(run_id,cancel) VALUES(?1,1) ON CONFLICT(run_id) DO UPDATE SET cancel=1",
                params![id]);
            let n = db.execute("UPDATE runs SET status='CANCELLED' WHERE id=?1 AND status IN ('QUEUED','RUNNING','CONVERGING','SOAK')",
                params![id]).unwrap_or(0);
            drop(db);
            audit(st, &user.name, "run-cancel", id);
            jresp(200, json!({"id":id,"cancelled":n>0,"note":"completed fixture runs cannot cancel"}))
        }
        ("POST", ["api", "check-runs", id, "gate"]) => {
            // M4 E1: any authenticated role (incl. adapter) may
            // *evaluate* the gate; only operator/admin may *ack*
            // PASS_WITH_WARNINGS (bound to ForgeCTM approver/SoD).
            if let Err(r) = need("gate_evaluate") { return r; }
            let ack = body_v.get("ack").and_then(|v| v.as_bool()).unwrap_or(false);
            if ack && !role_allowed(&user.role, "gate_ack") {
                audit(st, &user.name, "gate-ack-denied", &format!("{id} role={}", user.role));
                return err(403, "warning acknowledgement requires operator/admin (ForgeCTM approver/SoD); adapter/viewer cannot ack");
            }
            let action = body_v.get("action").and_then(|v| v.as_str()).unwrap_or("submit");
            if !matches!(action, "submit" | "complete") {
                return err(400, "action submit|complete");
            }
            match load_run(st, id) {
                Some(doc) if !adapter_may_access(&user, &doc) =>
                    err(403, "adapter actor may evaluate only its own runs"),
                Some(doc) => {
                    let overall = doc["overall"].as_str().unwrap_or("UNKNOWN");
                    // Stale pre baseline cannot open the submit gate.
                    let age = now() - doc["created"].as_i64().unwrap_or(0);
                    let stale = action == "submit" && doc["stage"].as_str() == Some("pre")
                        && age > PRE_RUN_TTL_SECS;
                    let effective = if stale { "UNKNOWN" } else { overall };
                    let mut decision = gate_decision(effective, action, ack);
                    decision["run_id"] = json!(id);
                    decision["stage"] = doc["stage"].clone();
                    decision["stale_pre_baseline"] = json!(stale);
                    decision["run_age_secs"] = json!(age);
                    decision["freshness_ttl_secs"] = json!(PRE_RUN_TTL_SECS);
                    decision["evidence_ref"] = evidence_ref(id);
                    decision["ack_actor"] = if ack { json!(user.name) } else { Value::Null };
                    decision["ack_reason"] = body_v.get("ack_reason").cloned().unwrap_or(Value::Null);
                    let allowed = decision["allowed"].as_bool().unwrap_or(false);
                    audit(st, &user.name, &format!("gate-{action}"),
                          &format!("{id} overall={overall} effective={effective} ack={ack} allowed={allowed} stale={stale}"));
                    jresp(200, decision)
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

        // ---------------- M2: device registry ----------------
        ("GET", ["api", "devices"]) => {
            if let Err(r) = need("read") { return r; }
            let devices = list_devices(st);
            jresp(200, json!({"devices": devices.iter()
                .map(|d| device_json(d, breaker_for(st, &d.credential_ref).as_ref()))
                .collect::<Vec<_>>(), "tier": TIER}))
        }
        ("POST", ["api", "devices"]) => {
            if let Err(r) = need("device_write") { return r; }
            let (name, host, port, vendor, cred) = match validate_device_input(&body_v) {
                Ok(x) => x, Err(e) => return err(400, &e) };
            let id = format!("dev-{}", &sha256_hex(&format!("{name}|{host}|{port}"))[..12]);
            let db = st.db.lock().unwrap();
            match db.execute("INSERT INTO devices(id,name,host,port,vendor,credential_ref,host_key_fingerprint,host_key_status,created,updated,actor) VALUES(?1,?2,?3,?4,?5,?6,NULL,'not_enrolled',?7,?7,?8)",
                params![id, name, host, port, vendor, cred, now(), user.name]) {
                Ok(_) => { drop(db); audit(st, &user.name, "device-create", &id);
                    let d = load_device(st, &id).unwrap();
                    jresp(201, device_json(&d, breaker_for(st, &d.credential_ref).as_ref())) }
                Err(e) => err(409, &format!("device exists or invalid: {e}")),
            }
        }
        ("GET", ["api", "devices", id]) => {
            if let Err(r) = need("read") { return r; }
            match load_device(st, id) {
                Some(d) => jresp(200, device_json(&d, breaker_for(st, &d.credential_ref).as_ref())),
                None => err(404, "device not found"),
            }
        }
        ("PUT", ["api", "devices", id]) => {
            if let Err(r) = need("device_write") { return r; }
            let existing = match load_device(st, id) { Some(d) => d, None => return err(404, "device not found") };
            let (name, host, port, vendor, cred) = match validate_device_input(&body_v) {
                Ok(x) => x, Err(e) => return err(400, &e) };
            // Changing host/port invalidates the pinned key: re-enrollment
            // is an explicit operator action, never automatic.
            let key_reset = host != existing.host || port != existing.port;
            let db = st.db.lock().unwrap();
            let res = if key_reset {
                db.execute("UPDATE devices SET name=?1,host=?2,port=?3,vendor=?4,credential_ref=?5,host_key_fingerprint=NULL,host_key_status='not_enrolled',updated=?6,actor=?7 WHERE id=?8",
                    params![name, host, port, vendor, cred, now(), user.name, id])
            } else {
                db.execute("UPDATE devices SET name=?1,host=?2,port=?3,vendor=?4,credential_ref=?5,updated=?6,actor=?7 WHERE id=?8",
                    params![name, host, port, vendor, cred, now(), user.name, id])
            };
            match res {
                Ok(_) => { drop(db);
                    audit(st, &user.name, "device-update",
                          &format!("{id} host_key_reset={key_reset}"));
                    let d = load_device(st, id).unwrap();
                    jresp(200, device_json(&d, breaker_for(st, &d.credential_ref).as_ref())) }
                Err(e) => err(409, &e.to_string()),
            }
        }
        ("DELETE", ["api", "devices", id]) => {
            if let Err(r) = need("device_write") { return r; }
            let db = st.db.lock().unwrap();
            let n = db.execute("DELETE FROM devices WHERE id=?1", params![id]).unwrap_or(0);
            drop(db);
            if n == 0 { return err(404, "device not found"); }
            audit(st, &user.name, "device-delete", id);
            jresp(200, json!({"id": id, "deleted": true}))
        }
        ("POST", ["api", "devices", id, "host-key", "probe"]) => {
            // Read-only probe: shows the presented fingerprint for
            // out-of-band verification. Enrolls NOTHING (no TOFU).
            if let Err(r) = need("enroll") { return r; }
            let d = match load_device(st, id) { Some(d) => d, None => return err(404, "device not found") };
            let cfg = SshConfig::from_env(&d.host, d.port, 10);
            match probe_host_key(&cfg, &|| false) {
                Ok((fp, _line)) => {
                    audit(st, &user.name, "host-key-probe", &format!("{id} presented={fp}"));
                    jresp(200, json!({"device_id": id, "presented_fingerprint": fp,
                        "pinned_fingerprint": d.host_key_fingerprint,
                        "host_key_status": d.host_key_status,
                        "enrolled": false,
                        "note": "probe only; verify out-of-band, then POST host-key/enroll"}))
                }
                Err(e) => err(409, &e.message()),
            }
        }
        ("POST", ["api", "devices", id, "host-key", "enroll"]) => {
            // Explicit audited enrollment (A6). Scheduled/adapter actors
            // can never enroll; there is no automatic TOFU anywhere.
            if let Err(r) = need("enroll") { return r; }
            let d = match load_device(st, id) { Some(d) => d, None => return err(404, "device not found") };
            let fp = body_v.get("fingerprint").and_then(|v| v.as_str()).unwrap_or("");
            if !valid_fingerprint(fp) {
                return err(400, "fingerprint must be SHA256:<43 base64 chars> (from out-of-band verification)");
            }
            if body_v.get("confirm").and_then(|v| v.as_bool()) != Some(true) {
                return err(400, "confirm:true required: enrollment is an explicit operator action");
            }
            let db = st.db.lock().unwrap();
            let _ = db.execute("UPDATE devices SET host_key_fingerprint=?1,host_key_status='enrolled',updated=?2,actor=?3 WHERE id=?4",
                params![fp, now(), user.name, id]);
            drop(db);
            audit(st, &user.name, "host-key-enroll",
                  &format!("{id} device={} fingerprint={fp}", d.name));
            let d = load_device(st, id).unwrap();
            jresp(200, device_json(&d, breaker_for(st, &d.credential_ref).as_ref()))
        }
        // ---------------- M2: credential breaker state ----------------
        ("GET", ["api", "credentials", "state"]) => {
            if let Err(r) = need("read") { return r; }
            let db = st.db.lock().unwrap();
            let mut stmt = db.prepare("SELECT credential_ref,failures,cooldown_until,last_error,updated FROM credential_state ORDER BY credential_ref").unwrap();
            let rows = stmt.query_map([], |r| Ok((r.get::<_,String>(0)?, r.get::<_,i64>(1)?,
                r.get::<_,i64>(2)?, r.get::<_,String>(3)?, r.get::<_,i64>(4)?)))
                .unwrap().filter_map(|r| r.ok()).collect::<Vec<_>>();
            drop(stmt); drop(db);
            let out: Vec<Value> = rows.iter().map(|(r, f, cd, le, up)| json!({
                "credential_ref": r, "failures": f, "cooldown_until": cd,
                "state": breaker_state(*f, *cd, st.breaker_threshold, now()),
                "last_error": le, "updated": up })).collect();
            jresp(200, json!({"credentials": out,
                "breaker_threshold": st.breaker_threshold,
                "breaker_cooldown_secs": st.breaker_cooldown_secs,
                "note": "references and breaker state only; secret values never stored or shown"}))
        }
        ("POST", ["api", "credentials", "reset"]) => {
            if let Err(r) = need("admin") { return r; }
            let cred_ref = body_v.get("credential_ref").and_then(|v| v.as_str()).unwrap_or("");
            if parse_credential_ref(cred_ref).is_err() { return err(400, "bad credential_ref"); }
            let db = st.db.lock().unwrap();
            let _ = db.execute("DELETE FROM credential_state WHERE credential_ref=?1", params![cred_ref]);
            drop(db);
            audit(st, &user.name, "credential-breaker-reset", cred_ref);
            jresp(200, json!({"credential_ref": cred_ref, "state": "closed", "failures": 0}))
        }
        // ---------------- M2: collection runs + snapshots ----------------
        ("POST", ["api", "collection-runs"]) => {
            if let Err(r) = need("collection_create") { return r; }
            create_collection_run(st, &user, &body_v)
        }
        ("GET", ["api", "collection-runs"]) => {
            if let Err(r) = need("read") { return r; }
            let db = st.db.lock().unwrap();
            let mut stmt = db.prepare("SELECT id,pack_id,stage,device,overall,status,created FROM runs WHERE id LIKE 'col-%' ORDER BY created").unwrap();
            let rows = stmt.query_map([], |r| Ok(json!({"id":r.get::<_,String>(0)?,"pack_id":r.get::<_,String>(1)?,
                "stage":r.get::<_,String>(2)?,"device":r.get::<_,String>(3)?,"overall":r.get::<_,String>(4)?,
                "status":r.get::<_,String>(5)?,"created":r.get::<_,i64>(6)?})))
                .unwrap().filter_map(|r| r.ok()).collect::<Vec<_>>();
            jresp(200, json!({"collection_runs": rows, "tier": TIER}))
        }
        ("GET", ["api", "collection-runs", id]) => {
            if let Err(r) = need("read") { return r; }
            match load_run(st, id) {
                Some(doc) if adapter_may_access(&user, &doc) => jresp(200, doc),
                Some(_) => err(403, "adapter actor may read only its own runs"),
                None => err(404, "collection run not found") }
        }
        ("POST", ["api", "collection-runs", id, "cancel"]) => {
            if let Err(r) = need("collection_create") { return r; }
            if user.role == "adapter" {
                match load_run(st, id) {
                    Some(doc) if adapter_may_access(&user, &doc) => {}
                    Some(_) => return err(403, "adapter actor may cancel only its own runs"),
                    None => return err(404, "collection run not found"),
                }
            }
            let db = st.db.lock().unwrap();
            let _ = db.execute("INSERT INTO run_control(run_id,cancel) VALUES(?1,1) ON CONFLICT(run_id) DO UPDATE SET cancel=1",
                params![id]);
            drop(db);
            audit(st, &user.name, "collection-cancel", id);
            jresp(200, json!({"id": id, "cancel_requested": true,
                "note": "bounded: in-flight ssh is killed, convergence polling stops"}))
        }
        ("GET", ["api", "snapshots"]) => {
            if let Err(r) = need("read") { return r; }
            let db = st.db.lock().unwrap();
            let mut stmt = db.prepare("SELECT id,run_id,device_id,device,stage,overall,created FROM snapshots ORDER BY created").unwrap();
            let rows = stmt.query_map([], |r| Ok(json!({"id":r.get::<_,String>(0)?,"run_id":r.get::<_,String>(1)?,
                "device_id":r.get::<_,String>(2)?,"device":r.get::<_,String>(3)?,"stage":r.get::<_,String>(4)?,
                "overall":r.get::<_,String>(5)?,"created":r.get::<_,i64>(6)?})))
                .unwrap().filter_map(|r| r.ok()).collect::<Vec<_>>();
            jresp(200, json!({"snapshots": rows, "tier": TIER}))
        }
        ("GET", ["api", "snapshots", id]) => {
            if let Err(r) = need("read") { return r; }
            let db = st.db.lock().unwrap();
            match db.query_row("SELECT doc FROM snapshots WHERE id=?1", params![id],
                |r| r.get::<_, String>(0)) {
                Ok(doc) => jresp(200, serde_json::from_str(&doc).unwrap()),
                Err(_) => err(404, "snapshot not found"),
            }
        }
        ("POST", ["api", "snapshots", "compare"]) => {
            if let Err(r) = need("read") { return r; }
            let pre_ref = body_v.get("pre_run_id").and_then(|v| v.as_str())
                .or_else(|| body_v.get("pre_snapshot_id").and_then(|v| v.as_str())).unwrap_or("");
            let post_ref = body_v.get("post_run_id").and_then(|v| v.as_str())
                .or_else(|| body_v.get("post_snapshot_id").and_then(|v| v.as_str())).unwrap_or("");
            let pre = resolve_snapshot_results(st, pre_ref);
            let post = resolve_snapshot_results(st, post_ref);
            match (pre, post) {
                (Some((pre_id, pre_res)), Some((post_id, post_res))) => {
                    let rows = compare_snapshots(&pre_res, &post_res);
                    jresp(200, json!({"pre_run_id": pre_id, "post_run_id": post_id,
                        "columns": ["pre", "expected", "post"], "rows": rows,
                        "compare_overall": compare_overall(&rows), "tier": TIER}))
                }
                _ => err(404, "pre/post run or snapshot not found"),
            }
        }
        _ => err(404, "route not found"),
    }
}
/// M4 adapter scoping: the adapter actor reads/cancels only runs it
/// created; human roles are unrestricted.
fn adapter_may_access(user: &User, doc: &Value) -> bool {
    user.role != "adapter" || doc["actor"].as_str() == Some(user.name.as_str())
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
/// Effective selectors: explicit per-check selectors win; otherwise
/// `configured_services` auto-includes only configured services (M3
/// whole-router selector, A3). Source/timestamp make N/A auditable
/// and stale sources UNKNOWN in the engine.
fn effective_selectors(pack: &Value, body_v: &Value) -> Map<String, Value> {
    let mut selectors = Map::new();
    if let Some(configured) = body_v.get("configured_services").and_then(|v| v.as_array()) {
        let configured: Vec<String> = configured.iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string())).collect();
        let source = body_v.get("selector_source").and_then(|v| v.as_str())
            .unwrap_or("configured_services");
        let ts = body_v.get("selector_source_ts").and_then(|v| v.as_i64())
            .unwrap_or_else(now);
        selectors = seeded::selectors_for_services(pack, &configured, source, ts);
    }
    if let Some(explicit) = body_v.get("selectors").and_then(|v| v.as_object()) {
        for (k, v) in explicit { selectors.insert(k.clone(), v.clone()); }
    }
    selectors
}
fn run_checks(pack: &Value, values: &Map<String, Value>, body_v: &Value) -> Vec<CheckResult> {
    let samples = body_v.get("samples").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let pre = body_v.get("pre_samples").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let selectors = effective_selectors(pack, body_v);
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
            if !adapter_may_access(user, &v) {
                return err(403, "adapter actor may replay only its own runs");
            }
            v["idempotent_replay"] = json!(true);
            return jresp(200, v);
        }
    }
    let pack_id = body_v.get("pack_id").and_then(|v| v.as_str()).unwrap_or("");
    let (pack_doc, stored_hash, pack_version) = {
        let db = st.db.lock().unwrap();
        match db.query_row("SELECT doc,hash,version FROM packs WHERE id=?1", params![pack_id],
            |r| Ok((r.get::<_,String>(0)?, r.get::<_,String>(1)?, r.get::<_,i64>(2)?))) {
            Ok(x) => x, Err(_) => return err(404, "pack not found"),
        }
    };
    if let Some(h) = body_v.get("pack_hash").and_then(|v| v.as_str()) {
        if h != stored_hash { return err(409, "pack_hash mismatch: approval pin invalid"); }
    }
    if let Some(v) = body_v.get("pack_version").and_then(|v| v.as_i64()) {
        if v != pack_version { return err(409, "pack_version mismatch: approval pin invalid"); }
    }
    let pack: Value = serde_json::from_str(&pack_doc).unwrap();
    // forgecheck/1 adapter contract names it intent_snapshot; intent
    // remains accepted (additive alias, same resolution/validation).
    let intent_in = body_v.get("intent_snapshot").or_else(|| body_v.get("intent"))
        .cloned().unwrap_or_else(|| json!({}));
    let intent = match resolve_intent(&pack, &intent_in) {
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
    let pin = approval_pin_versioned(pack_id, Some(pack_version), &stored_hash, &intent,
        body_v.get("pre_run_id").and_then(|v| v.as_str()), device, correlation);
    // Evidence: redacted already in results; encrypt before persist.
    let doc = json!({
        "id": run_id, "contract": CONTRACT, "tier": TIER, "status": "COMPLETED",
        "lifecycle": ["QUEUED","RUNNING","CONVERGING","SOAK","COMPLETED","FAILED","CANCELLED","EXPIRED"],
        "stage": stage, "device": device, "correlation": correlation,
        "pack_id": pack_id, "pack_version": pack_version, "pack_hash": stored_hash, "approval_pin": pin,
        "intent": intent, "overall": overall, "counts": counts(&results),
        "evidence_ref": evidence_ref(&run_id),
        "gate": {"submit_allowed_no_ack": gate_allows(&overall, false),
                 "submit_allowed_with_ack": gate_allows(&overall, true),
                 "complete_allowed_no_ack": gate_allows(&overall, false),
                 "complete_allowed_with_ack": gate_allows(&overall, true),
                 "submit": gate_decision(&overall, "submit", false),
                 "complete": gate_decision(&overall, "complete", false),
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
}// ---------------- M2 helpers: devices, breaker, collection ----------------
fn row_to_device(r: &rusqlite::Row) -> rusqlite::Result<Device> {
    Ok(Device {
        id: r.get(0)?, name: r.get(1)?, host: r.get(2)?,
        port: r.get::<_, i64>(3)? as u16, vendor: r.get(4)?,
        credential_ref: r.get(5)?, host_key_fingerprint: r.get(6)?,
        host_key_status: r.get(7)?, created: r.get(8)?,
        updated: r.get(9)?, actor: r.get(10)?,
    })
}
const DEVICE_COLS: &str = "id,name,host,port,vendor,credential_ref,host_key_fingerprint,host_key_status,created,updated,actor";
fn load_device(st: &State, id: &str) -> Option<Device> {
    let db = st.db.lock().unwrap();
    db.query_row(&format!("SELECT {DEVICE_COLS} FROM devices WHERE id=?1"),
        params![id], row_to_device).ok()
}
fn list_devices(st: &State) -> Vec<Device> {
    let db = st.db.lock().unwrap();
    let mut stmt = db.prepare(&format!("SELECT {DEVICE_COLS} FROM devices ORDER BY created")).unwrap();
    stmt.query_map([], row_to_device).unwrap().filter_map(|r| r.ok()).collect()
}
fn breaker_for(st: &State, credential_ref: &str) -> Option<Breaker> {
    let db = st.db.lock().unwrap();
    db.query_row("SELECT failures,cooldown_until,last_error,updated FROM credential_state WHERE credential_ref=?1",
        params![credential_ref], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?, r.get::<_, i64>(3)?))).ok()
        .map(|(f, cd, le, up)| Breaker {
            credential_ref: credential_ref.into(), failures: f, cooldown_until: cd,
            state: breaker_state(f, cd, st.breaker_threshold, now()).into(),
            last_error: le, updated: up })
}
fn breaker_record_auth_failure(st: &State, credential_ref: &str) -> Breaker {
    let cur = breaker_for(st, credential_ref);
    let failures = cur.as_ref().map(|b| b.failures).unwrap_or(0);
    // Cooldown expiry resets the count before counting anew.
    let failures = if cur.as_ref().map(|b| b.cooldown_until > 0 && b.cooldown_until <= now()).unwrap_or(false) {
        0
    } else { failures };
    let (f, cd) = breaker_on_auth_failure(failures, st.breaker_threshold,
        st.breaker_cooldown_secs, now());
    let db = st.db.lock().unwrap();
    let _ = db.execute("INSERT INTO credential_state(credential_ref,failures,cooldown_until,last_error,updated) VALUES(?1,?2,?3,'auth_failure',?4) ON CONFLICT(credential_ref) DO UPDATE SET failures=?2,cooldown_until=?3,last_error='auth_failure',updated=?4",
        params![credential_ref, f, cd, now()]);
    drop(db);
    breaker_for(st, credential_ref).unwrap()
}
fn breaker_record_success(st: &State, credential_ref: &str) {
    let db = st.db.lock().unwrap();
    let _ = db.execute("DELETE FROM credential_state WHERE credential_ref=?1",
        params![credential_ref]);
}
fn cancel_requested(st: &State, run_id: &str) -> bool {
    let db = st.db.lock().unwrap();
    db.query_row("SELECT cancel FROM run_control WHERE run_id=?1",
        params![run_id], |r| r.get::<_, i64>(0)).map(|c| c != 0).unwrap_or(false)
}
fn resolve_snapshot_results(st: &State, id: &str) -> Option<(String, Vec<Value>)> {
    if id.is_empty() { return None; }
    if let Some(doc) = load_run(st, id) {
        return Some((id.into(), doc["results"].as_array().cloned().unwrap_or_default()));
    }
    let db = st.db.lock().unwrap();
    let doc: String = db.query_row("SELECT doc FROM snapshots WHERE id=?1",
        params![id], |r| r.get(0)).ok()?;
    let v: Value = serde_json::from_str(&doc).ok()?;
    Some((v["run_id"].as_str().unwrap_or(id).into(),
          v["results"].as_array().cloned().unwrap_or_default()))
}
fn pre_samples_for(st: &State, pre_run_id: &str) -> std::collections::BTreeMap<String, String> {
    // Decrypted redacted evidence of the pre run, for compare operators.
    let mut out = std::collections::BTreeMap::new();
    if let Some(key) = &st.key {
        let rows: Vec<(String, String)> = {
            let db = st.db.lock().unwrap();
            let mut stmt = match db.prepare("SELECT check_name,redacted_enc FROM evidence WHERE run_id=?1") {
                Ok(s) => s, Err(_) => return out,
            };
            let rows = stmt.query_map(params![pre_run_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            }).map(|it| it.filter_map(|r| r.ok()).collect()).unwrap_or_default();
            rows
        };
        for (name, enc) in rows {
            if let Ok(text) = decrypt(key, &enc) { out.insert(name, text); }
        }
    }
    out
}
fn create_collection_run(st: &Arc<State>, user: &User, body_v: &Value) -> Resp {
    if st.key.is_none() {
        return err(409, "evidence key unavailable (vault): refusing collection, fail closed");
    }
    let idem = body_v.get("idempotency_key").and_then(|v| v.as_str()).unwrap_or("");
    if idem.is_empty() { return err(400, "idempotency_key required"); }
    {
        let db = st.db.lock().unwrap();
        if let Ok(doc) = db.query_row("SELECT doc FROM runs WHERE idempotency_key=?1",
            params![idem], |r| r.get::<_, String>(0)) {
            let mut v: Value = serde_json::from_str(&doc).unwrap();
            if !adapter_may_access(user, &v) {
                return err(403, "adapter actor may replay only its own runs");
            }
            v["idempotent_replay"] = json!(true);
            return jresp(200, v);
        }
    }
    let device_id = body_v.get("device_id").and_then(|v| v.as_str()).unwrap_or("");
    let device = match load_device(st, device_id) {
        Some(d) => d, None => return err(404, "device not found"),
    };
    let pack_id = body_v.get("pack_id").and_then(|v| v.as_str()).unwrap_or("");
    let (pack_doc, stored_hash, pack_version) = {
        let db = st.db.lock().unwrap();
        match db.query_row("SELECT doc,hash,version FROM packs WHERE id=?1", params![pack_id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))) {
            Ok(x) => x, Err(_) => return err(404, "pack not found"),
        }
    };
    if let Some(h) = body_v.get("pack_hash").and_then(|v| v.as_str()) {
        if h != stored_hash { return err(409, "pack_hash mismatch: approval pin invalid"); }
    }
    if let Some(v) = body_v.get("pack_version").and_then(|v| v.as_i64()) {
        if v != pack_version { return err(409, "pack_version mismatch: approval pin invalid"); }
    }
    let pack: Value = serde_json::from_str(&pack_doc).unwrap();
    if pack["vendor"].as_str() != Some(device.vendor.as_str()) {
        return err(400, "pack vendor does not match device vendor");
    }
    let intent_in = body_v.get("intent_snapshot").or_else(|| body_v.get("intent"))
        .cloned().unwrap_or_else(|| json!({}));
    let intent = match resolve_intent(&pack, &intent_in) {
        Ok(i) => i, Err(e) => return err(400, &e),
    };
    let stage = body_v.get("stage").and_then(|v| v.as_str()).unwrap_or("health");
    if !matches!(stage, "pre" | "post" | "health") { return err(400, "stage pre|post|health"); }
    if let Some(pre_id) = body_v.get("pre_run_id").and_then(|v| v.as_str()) {
        if load_run(st, pre_id).is_none() { return err(400, "pre_run_id not found"); }
    }
    let conv = body_v.get("convergence").cloned().unwrap_or(json!({}));
    let timeout_secs = conv.get("timeout_secs").and_then(|v| v.as_u64()).unwrap_or(0).min(300);
    let poll_ms = conv.get("poll_interval_ms").and_then(|v| v.as_u64()).unwrap_or(1000).clamp(50, 30_000);
    let cmd_timeout = body_v.get("command_timeout_secs").and_then(|v| v.as_u64()).unwrap_or(10).clamp(1, 60);
    let run_id = format!("col-{}", &sha256_hex(idem)[..16]);
    let correlation = body_v.get("correlation").and_then(|v| v.as_str()).map(|s| s.to_string());
    let doc = json!({
        "id": run_id, "contract": CONTRACT, "tier": TIER, "kind": "collection",
        "status": "QUEUED", "stage": stage, "device": device.name,
        "device_id": device.id, "correlation": correlation,
        "pack_id": pack_id, "pack_version": pack_version, "pack_hash": stored_hash,
        "evidence_ref": evidence_ref(&run_id),
        "pre_run_id": body_v.get("pre_run_id").cloned().unwrap_or(Value::Null),
        "intent": intent, "overall": "UNKNOWN", "results": [],
        "convergence": {"timeout_secs": timeout_secs, "poll_interval_ms": poll_ms, "attempts": 0},
        "created": now(), "actor": user.name, "idempotent_replay": false,
        "transport": "ssh catalogue-only, pinned host key, credential by reference",
    });
    {
        let db = st.db.lock().unwrap();
        if let Err(e) = db.execute("INSERT INTO runs(id,idempotency_key,pack_id,pack_hash,stage,device,correlation,overall,status,doc,created,actor) VALUES(?1,?2,?3,?4,?5,?6,?7,'UNKNOWN','QUEUED',?8,?9,?10)",
            params![run_id, idem, pack_id, stored_hash, stage, device.name, correlation,
                    canonical(&doc), now(), user.name]) {
            return err(409, &e.to_string());
        }
        let _ = db.execute("INSERT INTO run_control(run_id,cancel) VALUES(?1,0) ON CONFLICT(run_id) DO UPDATE SET cancel=0",
            params![run_id]);
    }
    audit(st, &user.name, "collection-create",
          &format!("{run_id} device={} pack={pack_id} stage={stage}", device.name));
    let job = CollectionJob {
        run_id: run_id.clone(), device, pack, pack_id: pack_id.into(),
        pack_hash: stored_hash, pack_version, intent, stage: stage.into(),
        correlation, body: body_v.clone(),
        timeout_secs, poll_ms, cmd_timeout, actor: user.name.clone(),
    };
    let st2 = Arc::clone(st);
    std::thread::spawn(move || execute_collection(&st2, job));
    if body_v.get("wait").and_then(|v| v.as_bool()) == Some(true) {
        // Bounded wait for terminal state (convergence budget + slack).
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_secs(timeout_secs + cmd_timeout * 4 + 30);
        loop {
            if let Some(doc) = load_run(st, &run_id) {
                let status = doc["status"].as_str().unwrap_or("");
                if matches!(status, "COMPLETED" | "FAILED" | "CANCELLED" | "EXPIRED") {
                    return jresp(201, doc);
                }
            }
            if std::time::Instant::now() > deadline {
                return jresp(202, load_run(st, &run_id).unwrap_or(doc));
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    jresp(202, doc)
}
struct CollectionJob {
    run_id: String, device: Device, pack: Value, pack_id: String,
    pack_hash: String, pack_version: i64, intent: Value, stage: String,
    correlation: Option<String>, body: Value,
    timeout_secs: u64, poll_ms: u64, cmd_timeout: u64, actor: String,
}
fn update_run_doc(st: &State, run_id: &str, doc: &Value, status: &str, overall: &str) {
    let db = st.db.lock().unwrap();
    let _ = db.execute("UPDATE runs SET doc=?1,status=?2,overall=?3 WHERE id=?4",
        params![canonical(doc), status, overall, run_id]);
}
fn execute_collection(st: &Arc<State>, job: CollectionJob) {
    let key = match &st.key { Some(k) => *k, None => return };
    let values: Map<String, Value> = job.intent["values"].as_object().cloned().unwrap_or_default();
    let selectors = effective_selectors(&job.pack, &job.body);
    let pre_run_id = job.body.get("pre_run_id").and_then(|v| v.as_str()).map(|s| s.to_string());
    let pre_samples = pre_run_id.as_deref().map(|id| pre_samples_for(st, id)).unwrap_or_default();
    let checks: Vec<Value> = job.pack["checks"].as_array().cloned().unwrap_or_default().into_iter()
        .filter(|c| {
            let s = c.get("stage").and_then(|v| v.as_str()).unwrap_or("both");
            s == "both" || s == job.stage || job.stage == "health"
        }).collect();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(job.timeout_secs);
    let mut attempt: u64 = 0;
    let mut history: Vec<Value> = Vec::new();
    let (results, overall, status, fatal) = loop {
        attempt += 1;
        let converging = attempt > 1;
        if let Some(mut doc) = load_run(st, &job.run_id) {
            doc["status"] = json!(if converging { "CONVERGING" } else { "RUNNING" });
            doc["convergence"]["attempts"] = json!(attempt);
            let st_status = if converging { "CONVERGING" } else { "RUNNING" };
            update_run_doc(st, &job.run_id, &doc, st_status, "UNKNOWN");
        }
        let (results, fatal) = collect_attempt(st, &job, &checks, &values, &selectors, &pre_samples);
        let overall = overall_verdict(&results);
        history.push(json!({"attempt": attempt, "overall": overall, "ts": now()}));
        if cancel_requested(st, &job.run_id) {
            break (results, overall, "CANCELLED", fatal);
        }
        let converged = matches!(overall.as_str(), "PASS" | "PASS_WITH_WARNINGS");
        if converged || fatal.is_some() || std::time::Instant::now() >= deadline {
            break (results, overall, "COMPLETED", fatal);
        }
        // Bounded convergence polling with cancel between polls.
        let mut waited = 0u64;
        while waited < job.poll_ms {
            if cancel_requested(st, &job.run_id) { break; }
            std::thread::sleep(std::time::Duration::from_millis(50));
            waited += 50;
        }
        if cancel_requested(st, &job.run_id) {
            break (results, overall, "CANCELLED", fatal);
        }
    };
    let pin = approval_pin_versioned(&job.pack_id, Some(job.pack_version), &job.pack_hash, &job.intent,
        pre_run_id.as_deref(), &job.device.name, job.correlation.as_deref());
    let snapshot_id = format!("snap-{}", &sha256_hex(&job.run_id)[..16]);
    let result_docs: Vec<Value> = results.iter().map(|r| json!({
        "name": r.name, "verdict": r.verdict, "on_fail": r.on_fail,
        "command": r.command, "catalogue_id": r.catalogue_id,
        "expected": r.expected, "actual": r.actual,
        "evidence_hash": r.evidence_hash, "parsed": r.parsed,
        "reason": r.reason })).collect();
    let breaker = breaker_for(st, &job.device.credential_ref);
    let doc = json!({
        "id": job.run_id, "contract": CONTRACT, "tier": TIER, "kind": "collection",
        "status": status, "stage": job.stage, "device": job.device.name,
        "device_id": job.device.id, "correlation": job.correlation,
        "pack_id": job.pack_id, "pack_version": job.pack_version, "pack_hash": job.pack_hash,
        "evidence_ref": evidence_ref(&job.run_id),
        "approval_pin": pin, "pre_run_id": pre_run_id,
        "intent": job.intent, "overall": overall, "counts": counts(&results),
        "gate": {"submit_allowed_no_ack": gate_allows(&overall, false),
                 "submit_allowed_with_ack": gate_allows(&overall, true),
                 "complete_allowed_no_ack": gate_allows(&overall, false),
                 "complete_allowed_with_ack": gate_allows(&overall, true),
                 "submit": gate_decision(&overall, "submit", false),
                 "complete": gate_decision(&overall, "complete", false),
                 "rollback_offered": overall == "FAIL" || overall == "UNKNOWN"},
        "results": result_docs, "snapshot_id": snapshot_id,
        "convergence": {"timeout_secs": job.timeout_secs,
                        "poll_interval_ms": job.poll_ms,
                        "attempts": attempt, "history": history},
        "collection_error": fatal.as_ref().map(|e| json!({
            "kind": e.kind(), "message": e.message() })),
        "credential_ref": job.device.credential_ref,
        "credential_breaker": breaker.as_ref().map(|b| json!({
            "state": b.state, "failures": b.failures,
            "cooldown_until": b.cooldown_until })),
        "host_key_status": job.device.host_key_status,
        "host_key_fingerprint": job.device.host_key_fingerprint,
        "transport": "ssh catalogue-only, pinned host key, credential by reference",
        "created": now(), "actor": job.actor, "run_ttl_secs": RUN_TTL_SECS,
        "idempotent_replay": false,
    });
    {
        let db = st.db.lock().unwrap();
        let _ = db.execute("UPDATE runs SET doc=?1,status=?2,overall=?3 WHERE id=?4",
            params![canonical(&doc), status, overall, job.run_id]);
        // Snapshot store reuses M1 evidence: redacted in memory by the
        // engine, AES-256-GCM encrypted before persist. Snapshot doc
        // carries verdicts/actual/parsed + evidence hashes, never raw.
        let snap_doc = json!({
            "id": snapshot_id, "run_id": job.run_id, "device_id": job.device.id,
            "device": job.device.name, "stage": job.stage, "overall": overall,
            "pack_id": job.pack_id, "pack_hash": job.pack_hash,
            "results": doc["results"].clone(), "tier": TIER, "created": now(),
        });
        let _ = db.execute("INSERT OR REPLACE INTO snapshots(id,run_id,device_id,device,stage,overall,doc,created,actor) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![snapshot_id, job.run_id, job.device.id, job.device.name,
                    job.stage, overall, canonical(&snap_doc), now(), job.actor]);
        let _ = db.execute("DELETE FROM evidence WHERE run_id=?1", params![job.run_id]);
        for r in &results {
            let _ = db.execute("INSERT INTO evidence(run_id,check_name,hash,redacted_enc,parsed,verdict,created) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![job.run_id, r.name, r.evidence_hash,
                        encrypt(&key, &r.redacted_sample),
                        canonical(&r.parsed.clone().unwrap_or(Value::Null)),
                        r.verdict, now()]);
        }
    }
    audit(st, &job.actor, "collection-complete",
          &format!("{} device={} overall={} status={} attempts={}",
                   job.run_id, job.device.name, overall, status, attempt));
}
/// One collection attempt: catalogue commands over SSH, evaluated by the
/// M1 engine. Fatal transport/trust/auth errors abort remaining checks
/// as UNKNOWN without further ssh attempts.
fn collect_attempt(st: &Arc<State>, job: &CollectionJob, checks: &[Value],
                   values: &Map<String, Value>, selectors: &Map<String, Value>,
                   pre_samples: &std::collections::BTreeMap<String, String>)
    -> (Vec<CheckResult>, Option<CollectError>) {
    let unknown_all = |checks: &[Value], reason: &str| -> Vec<CheckResult> {
        checks.iter().map(|c| {
            let name = c["name"].as_str().unwrap_or("");
            // Selector N/A still honoured via engine with no sample.
            if selectors.contains_key(name) {
                return evaluate_check(c, values, None, None, selectors.get(name), now());
            }
            let mut r = evaluate_check(c, values, None, None, None, now());
            r.reason = reason.into();
            r
        }).collect()
    };
    if cancel_requested(st, &job.run_id) {
        return (unknown_all(checks, "collection cancelled"), Some(CollectError::Cancelled));
    }
    // Circuit breaker: open = no ssh attempt at all.
    if let Some(b) = breaker_for(st, &job.device.credential_ref) {
        if b.state == "open" {
            return (unknown_all(checks, &CollectError::CircuitOpen.message()),
                    Some(CollectError::CircuitOpen));
        }
    }
    if job.device.host_key_status != "enrolled" || job.device.host_key_fingerprint.is_none() {
        return (unknown_all(checks, &CollectError::HostKeyNotEnrolled.message()),
                Some(CollectError::HostKeyNotEnrolled));
    }
    let cred = match resolve_credential(&job.device.credential_ref) {
        Ok(c) => c,
        Err(e) => {
            let e = CollectError::Credential(e);
            return (unknown_all(checks, &e.message()), Some(e));
        }
    };
    let cfg = SshConfig::from_env(&job.device.host, job.device.port, job.cmd_timeout);
    let run_id = job.run_id.clone();
    let st_cancel = Arc::clone(st);
    let cancel = move || cancel_requested(&st_cancel, &run_id);
    let mut results = Vec::new();
    let mut fatal: Option<CollectError> = None;
    let mut any_success = false;
    for check in checks {
        let name = check["name"].as_str().unwrap_or("").to_string();
        if let Some(e) = &fatal {
            if selectors.contains_key(&name) {
                results.push(evaluate_check(check, values, None, None, selectors.get(&name), now()));
            } else {
                let mut r = evaluate_check(check, values, None, None, None, now());
                r.reason = format!("not collected: {}", e.message());
                results.push(r);
            }
            continue;
        }
        // Selector N/A: no device contact for this check.
        if let Some(sel) = selectors.get(&name) {
            if sel.get("applicable").and_then(|v| v.as_bool()) == Some(false) {
                results.push(evaluate_check(check, values, None, None, Some(sel), now()));
                continue;
            }
        }
        let cat_id = check["catalogue_id"].as_str().unwrap_or("");
        let entry = match catalogue_entry(cat_id) {
            Some(e) => e,
            None => {
                results.push(evaluate_check(check, values, None, None, None, now()));
                continue;
            }
        };
        if entry.vendor != job.device.vendor {
            let mut r = evaluate_check(check, values, None, None, None, now());
            r.reason = format!("catalogue vendor {} != device vendor {}", entry.vendor, job.device.vendor);
            results.push(r);
            continue;
        }
        // Expand first: injection/typed-param failure never reaches ssh.
        // (evaluate_check re-expands; here we need the exact command.)
        let params = {
            // Reuse engine validation path by probing expansion with
            // intent-resolved params via a sample-less evaluation is not
            // enough; resolve params the same way the engine does.
            match resolve_check_params(check, values) {
                Ok(p) => p,
                Err(e) => {
                    let mut r = evaluate_check(check, values, None, None, None, now());
                    r.reason = e;
                    results.push(r);
                    continue;
                }
            }
        };
        let command = match expand_command(&entry, &params) {
            Ok(c) => c,
            Err(e) => {
                let mut r = evaluate_check(check, values, None, None, None, now());
                r.reason = e;
                results.push(r);
                continue;
            }
        };
        // Catalogue pagination exception applied in-session, audited.
        let session_setup = entry.pagination_exception.as_deref();
        audit(st, &job.actor, "ssh-collect",
              &format!("{} device={} catalogue_id={} command={} session_setup={}",
                       job.run_id, job.device.name, cat_id, command,
                       session_setup.unwrap_or("none")));
        match collect_command_with_setup(&cfg, &cred,
                              job.device.host_key_fingerprint.as_deref(),
                              session_setup, &command, &cancel) {
            Ok(output) => {
                any_success = true;
                let pre = pre_samples.get(&name).map(|s| s.as_str());
                results.push(evaluate_check(check, values, Some(&output), pre,
                                            selectors.get(&name), now()));
            }
            Err(e) => {
                let mut r = evaluate_check(check, values, None, None, None, now());
                r.command = Some(command);
                r.reason = e.message();
                results.push(r);
                if e == CollectError::AuthFailure {
                    let b = breaker_record_auth_failure(st, &job.device.credential_ref);
                    audit(st, &job.actor, "credential-auth-failure",
                          &format!("{} ref={} failures={} breaker={}",
                                   job.run_id, job.device.credential_ref, b.failures, b.state));
                }
                if e.fatal_for_run() { fatal = Some(e); }
            }
        }
    }
    if any_success {
        breaker_record_success(st, &job.device.credential_ref);
    }
    (results, fatal)
}
fn resolve_check_params(check: &Value, values: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    if let Some(params) = check.get("params").and_then(|v| v.as_object()) {
        for (k, v) in params {
            if let Some(var) = v.get("intent").and_then(|x| x.as_str()) {
                out.insert(k.clone(), values.get(var).cloned()
                    .ok_or(format!("intent {var} missing"))?);
            } else {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    Ok(out)
}

const GUI: &str = include_str!("gui.html");
