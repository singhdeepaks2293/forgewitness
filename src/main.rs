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
    db_path: PathBuf,
    users_path: PathBuf,
    schedule_min_interval_secs: i64,
    schedule_rate_budget_per_hour: i64,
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
        "schedule_write" => matches!(role, "admin" | "operator"),
        // scheduled actor is internal-only: no API action is allowed
        // for role "scheduled" (cannot enroll/publish/ack/raw).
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
        Some("backup") => {
            let db = PathBuf::from(req(args, "--db")?);
            let out = PathBuf::from(req(args, "--out")?);
            backup_db_file(&db, &out)?;
            Ok(format!("backup written {} (config: export via POST /api/admin/backup or copy users file separately; token values are never in the DB)\n", out.display()))
        }
        Some("restore") => {
            // Stop serve first: restore replaces the DB file.
            let db = PathBuf::from(req(args, "--db")?);
            let from = PathBuf::from(req(args, "--from")?);
            let force = args.iter().any(|a| a == "--force");
            restore_db_file(&db, &from, force)?;
            if let Some(cfg_path) = arg(args, "--config") {
                apply_backup_config(&db, &PathBuf::from(cfg_path))?;
            }
            Ok(format!("restored {} from {} (restart serve; evidence key must be the same vault key or evidence will not decrypt)\n",
                db.display(), from.display()))
        }
        _ => Err("usage: forgewitness catalogue|user-add --users F --name N --role R --token-env VAR|serve [--bind 127.0.0.1:8791] --users F --db F [--no-ui]|backup --db F --out F|restore --db F --from F [--config F] [--force]".into()),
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
         CREATE TABLE IF NOT EXISTS run_control(run_id TEXT PRIMARY KEY,cancel INTEGER);
         CREATE TABLE IF NOT EXISTS schedules(id TEXT PRIMARY KEY,name TEXT,pack_id TEXT,device_id TEXT,interval_secs INTEGER,jitter_secs INTEGER,enabled INTEGER,maintenance_json TEXT,intent_json TEXT,configured_services_json TEXT,next_run INTEGER,last_run INTEGER,last_status TEXT,created INTEGER,updated INTEGER,actor TEXT);
         CREATE TABLE IF NOT EXISTS schedule_records(id INTEGER PRIMARY KEY AUTOINCREMENT,schedule_id TEXT,ts INTEGER,status TEXT,run_id TEXT,overall TEXT,reason TEXT,actor TEXT);
         CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT);
         CREATE TABLE IF NOT EXISTS soaks(id TEXT PRIMARY KEY,run_id TEXT,status TEXT,verdict TEXT,config_json TEXT,reruns_json TEXT,created INTEGER,updated INTEGER,actor TEXT);",
    ).map_err(|e| e.to_string())?;
    let retention = (
        std::env::var("FORGEWITNESS_RETENTION_RAW_DAYS").ok().and_then(|v| v.parse().ok()).unwrap_or(30),
        std::env::var("FORGEWITNESS_RETENTION_PARSED_DAYS").ok().and_then(|v| v.parse().ok()).unwrap_or(90),
        std::env::var("FORGEWITNESS_RETENTION_VERDICT_DAYS").ok().and_then(|v| v.parse().ok()).unwrap_or(365),
    );
    let st = Arc::new(State { db: Mutex::new(conn), db_path: db_path.clone(), users_path, ui: !args.iter().any(|a| a == "--no-ui"),
                     schedule_min_interval_secs: std::env::var("FORGEWITNESS_SCHEDULE_MIN_INTERVAL_SECS").ok()
                         .and_then(|v| v.parse().ok()).filter(|v| *v >= 1)
                         .unwrap_or(m5::DEFAULT_MIN_SCHEDULE_INTERVAL_SECS),
                     schedule_rate_budget_per_hour: std::env::var("FORGEWITNESS_SCHEDULE_RATE_BUDGET_PER_HOUR").ok()
                         .and_then(|v| v.parse().ok()).filter(|v| *v >= 1)
                         .unwrap_or(m5::DEFAULT_RATE_BUDGET_PER_HOUR),
                     key: evidence_key(&db_path)?, retention,
                     breaker_threshold: std::env::var("FORGEWITNESS_CRED_BREAKER_THRESHOLD").ok()
                         .and_then(|v| v.parse().ok()).unwrap_or(3),
                     breaker_cooldown_secs: std::env::var("FORGEWITNESS_CRED_BREAKER_COOLDOWN_SECS").ok()
                         .and_then(|v| v.parse().ok()).unwrap_or(300) });
    // M5 scheduler loop: runs in both serve and serve --no-ui.
    // Sequential tick; each due schedule is claimed in the DB before
    // it runs, so loop + manual tick cannot double-run a slot.
    {
        let st_sched = Arc::clone(&st);
        let tick_secs: u64 = std::env::var("FORGEWITNESS_SCHEDULER_TICK_SECS").ok()
            .and_then(|v| v.parse().ok()).unwrap_or(15).clamp(1, 3600);
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(tick_secs));
            let _ = scheduler_tick(&st_sched, now(), "scheduler-loop");
            maybe_retention_purge(&st_sched);
        });
    }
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
            "m5":{"scheduled_deep_checks":"records not alerts; ForgeProbe owns notification",
                  "schedule_min_interval_secs":st.schedule_min_interval_secs,
                  "schedule_rate_budget_per_hour":st.schedule_rate_budget_per_hour,
                  "scheduler":"loop in serve and serve --no-ui; POST /api/scheduler/tick testable",
                  "forgeprobe_external":forgeprobe_config(st),
                  "soak":"Verified only after soak PASS; FAIL/UNKNOWN blocks, rollback offered only",
                  "retention_backup":"POST /api/admin/purge (raw/parsed/verdicts) + POST /api/admin/backup + backup/restore CLI"},
            "device_contact":"ssh-catalogue-only; M5 proven vs mock/fixture/fake ssh shim + mock ForgeProbe + live ForgeCTM smoke (fixture tier), no real device verified","catalogue_entries":catalogue().len(),"vendors":VENDORS,"ssh_transport":"system-openssh-strict-hostkey"}));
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
            test_sample(st, &body_v)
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
                if enc.is_empty() {
                    v["redacted_sample"] = json!(null);
                    v["purged"] = json!("raw evidence purged by retention policy");
                } else if raw_ok {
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
                    // M5 soak: Verified only after soak PASS. A
                    // configured soak that is running/FAIL/UNKNOWN
                    // blocks complete even when post overall PASS.
                    if action == "complete" {
                        if let Some(soak) = doc.get("soak").filter(|v| !v.is_null()) {
                            let sv = soak["verdict"].as_str().unwrap_or("UNKNOWN");
                            let ss = soak["status"].as_str().unwrap_or("");
                            decision["soak"] = soak.clone();
                            decision["verified"] = json!(sv == "PASS" && ss == "COMPLETED");
                            if !(sv == "PASS" && ss == "COMPLETED") {
                                decision["allowed"] = json!(false);
                                decision["rollback_offered"] = json!(true);
                                decision["auto_rollback"] = json!(false);
                                decision["reason"] = json!(format!(
                                    "soak {ss}/{sv}: not Verified; complete blocked, rollback offered only"));
                            }
                        } else {
                            decision["verified"] = Value::Null;
                            decision["soak"] = Value::Null;
                        }
                    }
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
            // Complete retention purge (M5): raw, parsed, verdicts.
            // Defaults from env (30/90/365d); explicit day overrides
            // are admin-only and audited (used by restore/purge drills).
            let days = |k: &str, d: i64| body_v.get(k).and_then(|v| v.as_f64()).unwrap_or(d as f64);
            let out = retention_purge(st, &user.name,
                days("raw_days", st.retention.0),
                days("parsed_days", st.retention.1),
                days("verdict_days", st.retention.2),
                body_v.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(false));
            jresp(200, out)
        }
        ("POST", ["api", "admin", "backup"]) => {
            if let Err(r) = need("admin") { return r; }
            match admin_backup(st, &user.name, &body_v) {
                Ok(v) => jresp(201, v), Err(e) => err(400, &e),
            }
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

        // ---------------- M5: schedules ----------------
        ("GET", ["api", "schedules"]) => {
            if let Err(r) = need("read") { return r; }
            jresp(200, json!({"schedules": list_schedules(st), "tier": TIER,
                "boundary": "scheduled deep checks produce records, not alerts; ForgeProbe owns notification",
                "min_interval_secs": st.schedule_min_interval_secs,
                "rate_budget_per_hour": st.schedule_rate_budget_per_hour}))
        }
        ("POST", ["api", "schedules"]) => {
            if let Err(r) = need("schedule_write") { return r; }
            create_schedule(st, &user, &body_v, None)
        }
        ("GET", ["api", "schedules", id]) => {
            if let Err(r) = need("read") { return r; }
            match load_schedule(st, id) {
                Some(v) => jresp(200, v), None => err(404, "schedule not found"),
            }
        }
        ("PUT", ["api", "schedules", id]) => {
            if let Err(r) = need("schedule_write") { return r; }
            if load_schedule(st, id).is_none() { return err(404, "schedule not found"); }
            create_schedule(st, &user, &body_v, Some(id))
        }
        ("DELETE", ["api", "schedules", id]) => {
            if let Err(r) = need("schedule_write") { return r; }
            let db = st.db.lock().unwrap();
            let n = db.execute("DELETE FROM schedules WHERE id=?1", params![id]).unwrap_or(0);
            drop(db);
            if n == 0 { return err(404, "schedule not found"); }
            audit(st, &user.name, "schedule-delete", id);
            jresp(200, json!({"id": id, "deleted": true}))
        }
        ("GET", ["api", "schedules", id, "records"]) => {
            if let Err(r) = need("read") { return r; }
            jresp(200, json!({"schedule_id": id, "records": schedule_records(st, id),
                "boundary": "records, not alerts; ForgeProbe owns notification"}))
        }
        ("POST", ["api", "schedules", id, "run-now"]) => {
            if let Err(r) = need("schedule_write") { return r; }
            // Manual trigger still runs as the scheduled actor and
            // still honours maintenance suppression unless force.
            let force = body_v.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
            match run_schedule_now(st, id, now(), force, &user.name) {
                Ok(v) => jresp(200, v), Err(e) => err(404, &e),
            }
        }
        ("POST", ["api", "scheduler", "tick"]) => {
            if let Err(r) = need("schedule_write") { return r; }
            let at = body_v.get("now").and_then(|v| v.as_i64()).unwrap_or_else(now);
            let records = scheduler_tick(st, at, &user.name);
            jresp(200, json!({"tick_at": at, "records": records,
                "boundary": "records, not alerts; ForgeProbe owns notification"}))
        }
        ("GET", ["api", "scheduler", "status"]) => {
            if let Err(r) = need("read") { return r; }
            let schedules = list_schedules(st);
            jresp(200, json!({"scheduler": "loop in serve and serve --no-ui",
                "min_interval_secs": st.schedule_min_interval_secs,
                "rate_budget_per_hour": st.schedule_rate_budget_per_hour,
                "schedules": schedules.len(),
                "enabled": schedules.iter().filter(|x| x["enabled"].as_bool() == Some(true)).count(),
                "boundary": "records, not alerts; ForgeProbe owns notification"}))
        }
        // ---------------- M5: ForgeProbe external ----------------
        ("GET", ["api", "forgeprobe", "config"]) => {
            if let Err(r) = need("read") { return r; }
            jresp(200, forgeprobe_config(st))
        }
        ("PUT", ["api", "forgeprobe", "config"]) => {
            if let Err(r) = need("admin") { return r; }
            let base = body_v.get("base_url").and_then(|v| v.as_str()).unwrap_or("");
            let tref = body_v.get("token_ref").and_then(|v| v.as_str()).unwrap_or("");
            if let Err(e) = m5::validate_forgeprobe_config(base, tref) {
                return err(400, &e);
            }
            set_setting(st, "forgeprobe_base_url", base);
            set_setting(st, "forgeprobe_token_ref", tref);
            audit(st, &user.name, "forgeprobe-config",
                  &format!("base_url={base} token_ref_set={}", !tref.is_empty()));
            jresp(200, forgeprobe_config(st))
        }
        ("POST", ["api", "forgeprobe", "test"]) => {
            if let Err(r) = need("schedule_write") { return r; }
            let spec = json!({"probe_kind": body_v.get("probe_kind").cloned().unwrap_or(json!("icmp")),
                "check_id": body_v.get("check_id").cloned().unwrap_or(Value::Null),
                "target": body_v.get("target").cloned().unwrap_or(Value::Null),
                "probe_name": body_v.get("probe_name").cloned().unwrap_or(Value::Null)});
            let (verdict, reason, actual) = fetch_probe_verdict(st, &spec);
            audit(st, &user.name, "forgeprobe-test", &format!("verdict={verdict}"));
            jresp(200, json!({"verdict": verdict, "reason": reason, "actual": actual,
                "tier": TIER,
                "note": "ForgeProbe down/unconfigured = UNKNOWN, never PASS"}))
        }
        // ---------------- M5: upgrade soak ----------------
        ("POST", ["api", "check-runs", id, "soak"]) => {
            if let Err(r) = need("schedule_write") { return r; }
            start_soak(st, &user, id, &body_v)
        }
        ("GET", ["api", "check-runs", id, "soak"]) => {
            if let Err(r) = need("read") { return r; }
            match load_run(st, id) {
                Some(doc) if !adapter_may_access(&user, &doc) =>
                    err(403, "adapter actor may read only its own runs"),
                Some(doc) => jresp(200, json!({"run_id": id,
                    "soak": doc.get("soak").cloned().unwrap_or(Value::Null),
                    "verified": doc.get("verified").cloned().unwrap_or(Value::Null),
                    "overall": doc["overall"]})),
                None => err(404, "run not found"),
            }
        }
        ("GET", ["api", "soaks", id]) => {
            if let Err(r) = need("read") { return r; }
            match load_soak(st, id) {
                Some(v) => jresp(200, v), None => err(404, "soak not found"),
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
fn test_sample(st: &State, body_v: &Value) -> Resp {
    // {pack, intent, samples:{check:sample}, pre_samples:{}, selectors:{}}
    let pack = match body_v.get("pack") {
        Some(p) => match validate_pack(p) { Ok(n) => n, Err(e) => return err(400, &e) },
        None => return err(400, "pack required"),
    };
    let intent = match resolve_intent(&pack, body_v.get("intent").unwrap_or(&json!({}))) {
        Ok(i) => i, Err(e) => return err(400, &e),
    };
    let values: Map<String, Value> = intent["values"].as_object().cloned().unwrap_or_default();
    let injected = inject_external_samples(st, &pack, body_v);
    let results = run_checks(&pack, &values, &injected);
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
    let injected = inject_external_samples(st, &pack, body_v);
    let mut results = run_checks(&pack, &values, &injected);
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
        "results": results.iter().map(|r| json!({"name":r.name,"kind":r.kind,"verdict":r.verdict,"on_fail":r.on_fail,
            "command":r.command,"catalogue_id":r.catalogue_id,"expected":r.expected,"actual":r.actual,
            "evidence_hash":r.evidence_hash,"parsed":r.parsed,"reason":r.reason})).collect::<Vec<_>>(),
        "created": now(), "actor": user.name, "run_ttl_secs": RUN_TTL_SECS,
        "soak": Value::Null, "verified": Value::Null,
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
        "request": body_v, "soak": Value::Null, "verified": Value::Null,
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
        "name": r.name, "kind": r.kind, "verdict": r.verdict, "on_fail": r.on_fail,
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
        "request": job.body, "soak": Value::Null, "verified": Value::Null,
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
    // M5 auto-soak: post-check soak config in the collection request
    // starts the soak; Verified only after soak PASS.
    if job.stage == "post" && status == "COMPLETED"
        && matches!(overall.as_str(), "PASS" | "PASS_WITH_WARNINGS")
    {
        if let Some(soak_cfg) = job.body.get("soak").filter(|v| v.is_object()) {
            let actor = User { name: job.actor.clone(),
                role: if job.actor.starts_with(m5::SCHEDULED_ACTOR_PREFIX) { "scheduled".into() } else { "operator".into() },
                token_hash: String::new(), revoked: false };
            let mut soak_body = soak_cfg.clone();
            soak_body["wait"] = json!(false);
            let _ = start_soak(st, &actor, &job.run_id, &soak_body);
        }
    }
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
    // M5 external checks: ForgeProbe verdicts, no SSH. Fixture sample
    // in the request wins; otherwise one live fetch per attempt.
    let external_samples: Map<String, Value> = {
        let injected = inject_external_samples(st, &job.pack, &job.body);
        injected.get("samples").and_then(|v| v.as_object()).cloned().unwrap_or_default()
    };
    let has_catalogue = checks.iter().any(|c| c["kind"].as_str() != Some("external")
        && selectors.get(c["name"].as_str().unwrap_or(""))
            .and_then(|sel| sel.get("applicable")).and_then(|v| v.as_bool()) != Some(false));
    if cancel_requested(st, &job.run_id) {
        return (unknown_all(checks, "collection cancelled"), Some(CollectError::Cancelled));
    }
    // SSH preconditions apply only to catalogue checks; external
    // verdicts are still consumed when the device pin is missing.
    let mut precheck_fatal: Option<CollectError> = None;
    if has_catalogue {
        if let Some(b) = breaker_for(st, &job.device.credential_ref) {
            if b.state == "open" {
                precheck_fatal = Some(CollectError::CircuitOpen);
            }
        }
        if precheck_fatal.is_none()
            && (job.device.host_key_status != "enrolled" || job.device.host_key_fingerprint.is_none())
        {
            // Scheduled/adapter actors never enroll: missing pin = UNKNOWN.
            precheck_fatal = Some(CollectError::HostKeyNotEnrolled);
        }
    }
    let cred = if has_catalogue && precheck_fatal.is_none() {
        match resolve_credential(&job.device.credential_ref) {
            Ok(c) => Some(c),
            Err(e) => {
                precheck_fatal = Some(CollectError::Credential(e));
                None
            }
        }
    } else { None };
    let cfg = SshConfig::from_env(&job.device.host, job.device.port, job.cmd_timeout);
    let run_id = job.run_id.clone();
    let st_cancel = Arc::clone(st);
    let cancel = move || cancel_requested(&st_cancel, &run_id);
    let mut results = Vec::new();
    let mut fatal: Option<CollectError> = None;
    let mut any_success = false;
    if let Some(e) = precheck_fatal {
        fatal = Some(e);
    }
    for check in checks {
        let name = check["name"].as_str().unwrap_or("").to_string();
        if check["kind"].as_str() == Some("external") {
            if let Some(sel) = selectors.get(&name) {
                if sel.get("applicable").and_then(|v| v.as_bool()) == Some(false) {
                    results.push(evaluate_check(check, values, None, None, Some(sel), now()));
                    continue;
                }
            }
            let sample = external_samples.get(&name).and_then(|v| v.as_str());
            results.push(evaluate_check(check, values, sample, None,
                                        selectors.get(&name), now()));
            continue;
        }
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
        match collect_command_with_setup(&cfg, cred.as_ref().unwrap(),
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

// ---------------- M5 helpers: schedules, ForgeProbe, soak, retention, backup ----
fn get_setting(st: &State, key: &str) -> Option<String> {
    let db = st.db.lock().unwrap();
    db.query_row("SELECT value FROM settings WHERE key=?1", params![key],
        |r| r.get::<_, String>(0)).ok().filter(|v| !v.is_empty())
}
fn set_setting(st: &State, key: &str, value: &str) {
    let db = st.db.lock().unwrap();
    let _ = db.execute("INSERT INTO settings(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2",
        params![key, value]);
}
fn schedule_row_to_json(r: &rusqlite::Row) -> rusqlite::Result<Value> {
    let parse = |i: usize| -> Value {
        serde_json::from_str(&r.get::<_, String>(i).unwrap_or_default()).unwrap_or(json!([]))
    };
    Ok(json!({"id": r.get::<_, String>(0)?, "name": r.get::<_, String>(1)?,
        "pack_id": r.get::<_, String>(2)?, "device_id": r.get::<_, String>(3)?,
        "interval_secs": r.get::<_, i64>(4)?, "jitter_secs": r.get::<_, i64>(5)?,
        "enabled": r.get::<_, i64>(6)? == 1,
        "maintenance_windows": parse(7), "intent": parse(8),
        "configured_services": parse(9),
        "next_run": r.get::<_, i64>(10)?, "last_run": r.get::<_, Option<i64>>(11)?,
        "last_status": r.get::<_, Option<String>>(12)?,
        "created": r.get::<_, i64>(13)?, "updated": r.get::<_, i64>(14)?,
        "actor": r.get::<_, String>(15)?,
        "scheduled_actor": m5::scheduled_actor(&r.get::<_, String>(0)?),
        "boundary": "records, not alerts; ForgeProbe owns notification"}))
}
const SCHEDULE_COLS: &str = "id,name,pack_id,device_id,interval_secs,jitter_secs,enabled,maintenance_json,intent_json,configured_services_json,next_run,last_run,last_status,created,updated,actor";
fn load_schedule(st: &State, id: &str) -> Option<Value> {
    let db = st.db.lock().unwrap();
    db.query_row(&format!("SELECT {SCHEDULE_COLS} FROM schedules WHERE id=?1"),
        params![id], schedule_row_to_json).ok()
}
fn list_schedules(st: &State) -> Vec<Value> {
    let db = st.db.lock().unwrap();
    let mut stmt = db.prepare(&format!("SELECT {SCHEDULE_COLS} FROM schedules ORDER BY created")).unwrap();
    stmt.query_map([], schedule_row_to_json).unwrap().filter_map(|r| r.ok()).collect()
}
fn schedule_records(st: &State, schedule_id: &str) -> Vec<Value> {
    let db = st.db.lock().unwrap();
    let mut stmt = db.prepare(
        "SELECT id,ts,status,run_id,overall,reason,actor FROM schedule_records WHERE schedule_id=?1 ORDER BY id DESC LIMIT 100").unwrap();
    stmt.query_map(params![schedule_id], |r| Ok(json!({"id": r.get::<_, i64>(0)?,
        "ts": r.get::<_, i64>(1)?, "status": r.get::<_, String>(2)?,
        "run_id": r.get::<_, Option<String>>(3)?, "overall": r.get::<_, Option<String>>(4)?,
        "reason": r.get::<_, String>(5)?, "actor": r.get::<_, String>(6)?})))
        .unwrap().filter_map(|r| r.ok()).collect()
}
fn record_schedule(st: &State, schedule_id: &str, ts: i64, status: &str,
                   run_id: Option<&str>, overall: Option<&str>, reason: &str) -> Value {
    let actor = m5::scheduled_actor(schedule_id);
    {
        let db = st.db.lock().unwrap();
        let _ = db.execute("INSERT INTO schedule_records(schedule_id,ts,status,run_id,overall,reason,actor) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![schedule_id, ts, status, run_id, overall, redact(reason), actor]);
        let _ = db.execute("UPDATE schedules SET last_status=?1,updated=?2 WHERE id=?3",
            params![status, ts, schedule_id]);
    }
    audit(st, &actor, &format!("schedule-{status}"),
          &format!("{schedule_id} run={} overall={} {reason}",
                   run_id.unwrap_or("-"), overall.unwrap_or("-")));
    json!({"schedule_id": schedule_id, "ts": ts, "status": status,
           "run_id": run_id, "overall": overall, "reason": reason, "actor": actor,
           "boundary": "record, not alert; ForgeProbe owns notification"})
}
fn create_schedule(st: &State, user: &User, body_v: &Value, existing_id: Option<&str>) -> Resp {
    // Pack/device must exist; intent validated against pack schema.
    let pack_id = body_v.get("pack_id").and_then(|v| v.as_str()).unwrap_or("");
    let device_id = body_v.get("device_id").and_then(|v| v.as_str()).unwrap_or("");
    let pack_doc = {
        let db = st.db.lock().unwrap();
        db.query_row("SELECT doc FROM packs WHERE id=?1", params![pack_id],
            |r| r.get::<_, String>(0)).ok()
    };
    let pack_doc = match pack_doc { Some(d) => d, None => return err(404, "pack not found") };
    let device = match load_device(st, device_id) {
        Some(d) => d, None => return err(404, "device not found"),
    };
    let pack: Value = serde_json::from_str(&pack_doc).unwrap();
    if pack["vendor"].as_str() != Some(device.vendor.as_str()) {
        return err(400, "pack vendor does not match device vendor");
    }
    if let Err(e) = resolve_intent(&pack, body_v.get("intent").unwrap_or(&json!({}))) {
        return err(400, &e);
    }
    // Rate budget: summed enabled rate for this device (excluding self).
    let existing_rate: f64 = list_schedules(st).iter()
        .filter(|x| x["device_id"].as_str() == Some(device_id)
            && x["enabled"].as_bool() == Some(true)
            && Some(x["id"].as_str().unwrap_or("")) != existing_id)
        .map(|x| 3600.0 / x["interval_secs"].as_i64().unwrap_or(3600).max(1) as f64)
        .sum();
    let norm = match m5::validate_schedule(body_v, st.schedule_min_interval_secs,
                                           st.schedule_rate_budget_per_hour, existing_rate) {
        Ok(n) => n, Err(e) => return err(400, &e),
    };
    let ts = now();
    let id = existing_id.map(|s| s.to_string()).unwrap_or_else(||
        format!("sched-{}", &sha256_hex(&format!("{}|{}|{}|{ts}", norm["name"].as_str().unwrap_or(""), pack_id, device_id))[..12]));
    let first_due = body_v.get("first_run_at").and_then(|v| v.as_i64())
        .unwrap_or(ts + norm["interval_secs"].as_i64().unwrap_or(300));
    let db = st.db.lock().unwrap();
    let res = if existing_id.is_some() {
        db.execute("UPDATE schedules SET name=?1,pack_id=?2,device_id=?3,interval_secs=?4,jitter_secs=?5,enabled=?6,maintenance_json=?7,intent_json=?8,configured_services_json=?9,updated=?10,actor=?11 WHERE id=?12",
            params![norm["name"].as_str().unwrap(), pack_id, device_id,
                    norm["interval_secs"].as_i64().unwrap(), norm["jitter_secs"].as_i64().unwrap(),
                    norm["enabled"].as_bool().unwrap() as i64,
                    canonical(&norm["maintenance_windows"]), canonical(&norm["intent"]),
                    canonical(&norm["configured_services"]), ts, user.name, id])
    } else {
        db.execute("INSERT INTO schedules(id,name,pack_id,device_id,interval_secs,jitter_secs,enabled,maintenance_json,intent_json,configured_services_json,next_run,last_run,last_status,created,updated,actor) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,NULL,NULL,?12,?12,?13)",
            params![id, norm["name"].as_str().unwrap(), pack_id, device_id,
                    norm["interval_secs"].as_i64().unwrap(), norm["jitter_secs"].as_i64().unwrap(),
                    norm["enabled"].as_bool().unwrap() as i64,
                    canonical(&norm["maintenance_windows"]), canonical(&norm["intent"]),
                    canonical(&norm["configured_services"]), first_due, ts, user.name])
    };
    drop(db);
    match res {
        Ok(_) => {
            audit(st, &user.name, if existing_id.is_some() { "schedule-update" } else { "schedule-create" },
                  &format!("{id} pack={pack_id} device={device_id} interval={} enabled={}",
                           norm["interval_secs"], norm["enabled"]));
            let mut v = load_schedule(st, &id).unwrap();
            v["rate_per_hour"] = norm["rate_per_hour"].clone();
            jresp(if existing_id.is_some() { 200 } else { 201 }, v)
        }
        Err(e) => err(409, &e.to_string()),
    }
}
/// Run one schedule slot as the scheduled actor. Maintenance
/// suppression and rate budget produce records with no run; a
/// missing/mismatched host-key pin produces an UNKNOWN run record
/// (collection refuses pre-auth) — scheduled runs never enroll keys.
fn run_schedule_slot(st: &Arc<State>, sched: &Value, due: i64, at: i64, force: bool) -> Value {
    let id = sched["id"].as_str().unwrap_or("").to_string();
    if !force {
        if let Some(w) = m5::in_maintenance(&sched["maintenance_windows"], at) {
            return record_schedule(st, &id, at, "suppressed", None, None,
                &format!("maintenance window {}..{} {}: suppressed, no run, no alert",
                         w["start"], w["end"], w["reason"].as_str().unwrap_or("")));
        }
        // Runtime rate budget: actual runs for this device in last hour.
        let device_id = sched["device_id"].as_str().unwrap_or("");
        let recent: i64 = {
            let db = st.db.lock().unwrap();
            db.query_row("SELECT COUNT(*) FROM schedule_records r JOIN schedules s ON s.id=r.schedule_id WHERE s.device_id=?1 AND r.status='ran' AND r.ts>?2",
                params![device_id, at - 3600], |r| r.get(0)).unwrap_or(0)
        };
        if recent >= st.schedule_rate_budget_per_hour {
            return record_schedule(st, &id, at, "rate_limited", None, None,
                &format!("rate budget {}/hour/device reached ({recent} runs in last hour): no run",
                         st.schedule_rate_budget_per_hour));
        }
    }
    let actor = User { name: m5::scheduled_actor(&id), role: "scheduled".into(),
                       token_hash: String::new(), revoked: false };
    let body = json!({"device_id": sched["device_id"], "pack_id": sched["pack_id"],
        "stage": "health", "intent": sched["intent"],
        "configured_services": sched["configured_services"],
        "correlation": format!("schedule:{id}"),
        "idempotency_key": format!("sched-{id}-{due}"), "wait": true});
    let (status, _ctype, text) = create_collection_run(st, &actor, &body);
    let doc: Value = serde_json::from_str(&text).unwrap_or(json!({}));
    if status >= 400 {
        return record_schedule(st, &id, at, "unknown", None, Some("UNKNOWN"),
            &format!("scheduled collection refused HTTP {status}: {}",
                     doc["error"].as_str().unwrap_or("")));
    }
    let overall = doc["overall"].as_str().unwrap_or("UNKNOWN").to_string();
    let run_id = doc["id"].as_str().unwrap_or("").to_string();
    let reason = if overall == "UNKNOWN" {
        format!("scheduled deep check UNKNOWN ({}); host keys are never enrolled by scheduled runs",
                doc["collection_error"]["message"].as_str().unwrap_or("see run evidence"))
    } else {
        "scheduled deep check record (not an alert)".to_string()
    };
    record_schedule(st, &id, at, "ran", Some(&run_id), Some(&overall), &reason)
}
fn run_schedule_now(st: &Arc<State>, id: &str, at: i64, force: bool, _requested_by: &str)
    -> Result<Value, String>
{
    let sched = load_schedule(st, id).ok_or("schedule not found")?;
    Ok(run_schedule_slot(st, &sched, at, at, force))
}
/// Testable scheduler tick: claim each due enabled schedule
/// (advance next_run with jitter first, so concurrent ticks cannot
/// double-run), then run/suppress/rate-limit it with a record.
fn scheduler_tick(st: &Arc<State>, at: i64, _actor: &str) -> Vec<Value> {
    let due: Vec<Value> = list_schedules(st).into_iter()
        .filter(|x| x["enabled"].as_bool() == Some(true)
            && x["next_run"].as_i64().map(|n| n <= at).unwrap_or(false))
        .collect();
    let mut records = Vec::new();
    for sched in due {
        let id = sched["id"].as_str().unwrap_or("").to_string();
        let due_at = sched["next_run"].as_i64().unwrap_or(at);
        let next = m5::next_run_after(&id, due_at.max(at - sched["interval_secs"].as_i64().unwrap_or(300)),
            sched["interval_secs"].as_i64().unwrap_or(300),
            sched["jitter_secs"].as_i64().unwrap_or(0));
        let claimed = {
            let db = st.db.lock().unwrap();
            db.execute("UPDATE schedules SET next_run=?1,last_run=?2 WHERE id=?3 AND next_run=?4 AND enabled=1",
                params![next.max(at + 1), at, id, due_at]).unwrap_or(0)
        };
        if claimed == 0 {
            continue; // another tick claimed this slot
        }
        records.push(run_schedule_slot(st, &sched, due_at, at, false));
    }
    records
}

// ---------------- ForgeProbe client ----------------
fn forgeprobe_config(st: &State) -> Value {
    let base = std::env::var("FORGEWITNESS_FORGEPROBE_URL").ok().filter(|v| !v.is_empty())
        .or_else(|| get_setting(st, "forgeprobe_base_url")).unwrap_or_default();
    let tref = std::env::var("FORGEWITNESS_FORGEPROBE_TOKEN_REF").ok().filter(|v| !v.is_empty())
        .or_else(|| get_setting(st, "forgeprobe_token_ref")).unwrap_or_default();
    json!({"base_url": base, "token_ref": tref,
           "configured": !base.is_empty(),
           "token_ref_set": !tref.is_empty(),
           "api": "GET /api/checks (ForgeProbe items[]: kind icmp|dns|http|tcp, last_status OK|PROBLEM|UNKNOWN)",
           "boundary": "ForgeProbe owns ping/DNS/HTTP/port tests and notification; ForgeWitness consumes verdicts, down = UNKNOWN",
           "tier": "mock ForgeProbe proven; no real ForgeProbe verified"})
}
fn forgeprobe_fetch_checks(st: &State) -> Result<Vec<Value>, String> {
    let cfg = forgeprobe_config(st);
    let base = cfg["base_url"].as_str().unwrap_or("").trim_end_matches('/').to_string();
    if base.is_empty() {
        return Err("forgeprobe not configured".into());
    }
    m5::validate_forgeprobe_config(&base, cfg["token_ref"].as_str().unwrap_or(""))?;
    let rest = base.strip_prefix("http://").ok_or("forgeprobe base_url must be http://")?;
    let hostport = rest.split('/').next().unwrap_or("").to_string();
    let token = match cfg["token_ref"].as_str().unwrap_or("").strip_prefix("env:") {
        Some(name) if !name.is_empty() => std::env::var(name)
            .map_err(|_| format!("forgeprobe token env var {name} not set"))?,
        _ => String::new(),
    };
    use std::io::{Read as _, Write as _};
    let addr: std::net::SocketAddr = {
        use std::net::ToSocketAddrs as _;
        hostport.to_socket_addrs().map_err(|e| format!("forgeprobe resolve {hostport}: {e}"))?
            .next().ok_or("forgeprobe resolve: no address")?
    };
    let mut stream = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(3))
        .map_err(|e| format!("forgeprobe unreachable at {hostport}: {e}"))?;
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(3)));
    let auth = if token.is_empty() { String::new() }
               else { format!("Authorization: Bearer {token}\r\n") };
    let req = format!("GET /api/checks?limit=500 HTTP/1.1\r\nHost: {hostport}\r\nAccept: application/json\r\n{auth}Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).map_err(|e| format!("forgeprobe write: {e}"))?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).map_err(|e| format!("forgeprobe read: {e}"))?;
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n").ok_or("forgeprobe response malformed")?;
    let status: u16 = head.lines().next().and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok()).unwrap_or(0);
    if status != 200 {
        return Err(format!("forgeprobe HTTP {status}"));
    }
    let decoded = if head.to_lowercase().contains("transfer-encoding: chunked") {
        let mut out = String::new();
        let mut rest = body;
        loop {
            let Some((size_line, after)) = rest.split_once("\r\n") else { break };
            let Ok(size) = usize::from_str_radix(size_line.trim(), 16) else { break };
            if size == 0 || after.len() < size { break; }
            out.push_str(&after[..size]);
            rest = after[size..].strip_prefix("\r\n").unwrap_or(&after[size..]);
        }
        out
    } else { body.to_string() };
    let v: Value = serde_json::from_str(&decoded)
        .map_err(|e| format!("forgeprobe bad json: {e}"))?;
    if let Some(items) = v["items"].as_array() {
        return Ok(items.clone());
    }
    if let Some(items) = v["checks"].as_array() {
        return Ok(items.clone());
    }
    if let Some(items) = v.as_array() {
        return Ok(items.clone());
    }
    Err("forgeprobe /api/checks: no items[]".into())
}
fn fetch_probe_verdict(st: &State, spec: &Value) -> (String, String, Value) {
    match forgeprobe_fetch_checks(st) {
        Ok(items) => m5::probe_verdict(m5::match_probe_check(&items, spec), now()),
        Err(e) => ("UNKNOWN".into(), format!("forgeprobe down/unconfigured: {e}"),
                   json!({"source": "forgeprobe", "found": false, "error": redact(&e)})),
    }
}
/// Inject ForgeProbe verdict samples for external checks that have
/// no fixture sample. One fetch per run; down = UNKNOWN samples.
fn inject_external_samples(st: &State, pack: &Value, body_v: &Value) -> Value {
    let external: Vec<Value> = pack["checks"].as_array().cloned().unwrap_or_default()
        .into_iter().filter(|c| c["kind"].as_str() == Some("external")).collect();
    if external.is_empty() {
        return body_v.clone();
    }
    let mut out = body_v.clone();
    let mut samples = out.get("samples").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let missing: Vec<&Value> = external.iter()
        .filter(|c| !samples.contains_key(c["name"].as_str().unwrap_or(""))).collect();
    if missing.is_empty() {
        return out;
    }
    match forgeprobe_fetch_checks(st) {
        Ok(items) => {
            for c in missing {
                let spec = c.get("external").cloned().unwrap_or(json!({}));
                let (verdict, reason, actual) =
                    m5::probe_verdict(m5::match_probe_check(&items, &spec), now());
                samples.insert(c["name"].as_str().unwrap_or("").into(),
                               json!(m5::external_sample(&verdict, &reason, &actual)));
            }
        }
        Err(e) => {
            for c in missing {
                let actual = json!({"source": "forgeprobe", "found": false,
                                    "error": redact(&e)});
                samples.insert(c["name"].as_str().unwrap_or("").into(),
                    json!(m5::external_sample("UNKNOWN",
                        &format!("forgeprobe down/unconfigured: {e}"), &actual)));
            }
        }
    }
    out["samples"] = Value::Object(samples);
    out
}

// ---------------- Upgrade soak ----------------
fn load_soak(st: &State, id: &str) -> Option<Value> {
    let db = st.db.lock().unwrap();
    db.query_row("SELECT id,run_id,status,verdict,config_json,reruns_json,created,updated,actor FROM soaks WHERE id=?1",
        params![id], |r| Ok(json!({"id": r.get::<_, String>(0)?, "run_id": r.get::<_, String>(1)?,
            "status": r.get::<_, String>(2)?, "verdict": r.get::<_, String>(3)?,
            "config": serde_json::from_str::<Value>(&r.get::<_, String>(4)?).unwrap_or(json!({})),
            "reruns": serde_json::from_str::<Value>(&r.get::<_, String>(5)?).unwrap_or(json!([])),
            "created": r.get::<_, i64>(6)?, "updated": r.get::<_, i64>(7)?,
            "actor": r.get::<_, String>(8)?,
            "verified": r.get::<_, String>(3)? == "PASS" && r.get::<_, String>(2)? == "COMPLETED",
            "rollback_offered": matches!(r.get::<_, String>(3)?.as_str(), "FAIL" | "UNKNOWN"),
            "auto_rollback": false}))).ok()
}
fn start_soak(st: &Arc<State>, user: &User, run_id: &str, body_v: &Value) -> Resp {
    let doc = match load_run(st, run_id) {
        Some(d) => d, None => return err(404, "run not found"),
    };
    if doc["stage"].as_str() != Some("post") {
        return err(400, "soak applies to a post-check run (stage=post)");
    }
    let overall = doc["overall"].as_str().unwrap_or("UNKNOWN");
    if !matches!(overall, "PASS" | "PASS_WITH_WARNINGS") {
        return err(409, &format!("post overall {overall}: soak cannot verify a failed/unknown post-check; rollback offered only"));
    }
    if let Some(existing) = doc.get("soak").filter(|v| !v.is_null()) {
        if existing["status"].as_str() == Some("RUNNING") {
            return jresp(200, json!({"run_id": run_id, "soak": existing,
                "note": "soak already running"}));
        }
    }
    let cfg = match m5::validate_soak(body_v) {
        Ok(c) => c, Err(e) => return err(400, &e),
    };
    let soak_id = format!("soak-{}", &sha256_hex(&format!("{run_id}|{}", now()))[..16]);
    {
        let db = st.db.lock().unwrap();
        let _ = db.execute("INSERT INTO soaks(id,run_id,status,verdict,config_json,reruns_json,created,updated,actor) VALUES(?1,?2,'RUNNING','UNKNOWN',?3,'[]',?4,?4,?5)",
            params![soak_id, run_id, canonical(&cfg), now(), user.name]);
    }
    // Mark run not-Verified until soak PASS.
    update_run_soak(st, run_id, &json!({"id": soak_id, "status": "RUNNING",
        "verdict": "UNKNOWN", "config": cfg, "reruns": [],
        "note": "Verified only after soak PASS"}), false);
    audit(st, &user.name, "soak-start",
          &format!("{run_id} soak={soak_id} duration={} interval={}",
                   cfg["duration_secs"], cfg["interval_secs"]));
    let st2 = Arc::clone(st);
    let (uid, uname, urole) = (run_id.to_string(), user.name.clone(), user.role.clone());
    let body = body_v.clone();
    let sid = soak_id.clone();
    std::thread::spawn(move || execute_soak(&st2, &uid, &sid, &uname, &urole, &body));
    if body_v.get("wait").and_then(|v| v.as_bool()) == Some(true) {
        let deadline = std::time::Instant::now()
            + std::time::Duration::from_secs(cfg["duration_secs"].as_u64().unwrap_or(1800) + 120);
        loop {
            if let Some(v) = load_soak(st, &soak_id) {
                if v["status"].as_str() == Some("COMPLETED") {
                    let run = load_run(st, run_id).unwrap_or(json!({}));
                    return jresp(200, json!({"run_id": run_id, "soak": v,
                        "verified": run.get("verified").cloned().unwrap_or(json!(false)),
                        "overall": run["overall"]}));
                }
            }
            if std::time::Instant::now() > deadline {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    jresp(202, json!({"run_id": run_id, "soak_id": soak_id, "status": "RUNNING",
        "config": cfg, "verified": false,
        "note": "Verified only after soak PASS; FAIL/UNKNOWN blocks, rollback offered only"}))
}
fn update_run_soak(st: &State, run_id: &str, soak: &Value, verified: bool) {
    if let Some(mut doc) = load_run(st, run_id) {
        doc["soak"] = soak.clone();
        doc["verified"] = json!(verified);
        let status = doc["status"].as_str().unwrap_or("COMPLETED").to_string();
        let overall = doc["overall"].as_str().unwrap_or("UNKNOWN").to_string();
        update_run_doc(st, run_id, &doc, &status, &overall);
    }
}
fn execute_soak(st: &Arc<State>, run_id: &str, soak_id: &str,
                actor_name: &str, actor_role: &str, body_v: &Value) {
    let doc = match load_run(st, run_id) { Some(d) => d, None => return };
    let cfg = m5::validate_soak(body_v).unwrap_or(json!({}));
    let duration = cfg["duration_secs"].as_i64().unwrap_or(1800);
    let interval = cfg["interval_secs"].as_i64().unwrap_or(300).max(1);
    let planned = cfg["planned_reruns"].as_i64().unwrap_or(1);
    let baseline: Vec<Value> = doc["results"].as_array().cloned().unwrap_or_default();
    let baseline_samples = pre_samples_for(st, run_id);
    // Volatility map from the pack.
    let mut volatility = std::collections::BTreeMap::new();
    {
        let pack_id = doc["pack_id"].as_str().unwrap_or("");
        let db = st.db.lock().unwrap();
        if let Ok(pack_doc) = db.query_row("SELECT doc FROM packs WHERE id=?1",
            params![pack_id], |r| r.get::<_, String>(0)) {
            let pack: Value = serde_json::from_str(&pack_doc).unwrap_or(json!({}));
            for c in pack["checks"].as_array().cloned().unwrap_or_default() {
                volatility.insert(c["name"].as_str().unwrap_or("").into(),
                    c["volatility"].as_str().unwrap_or("state").into());
            }
        }
    }
    let samples_sequence: Vec<Value> = body_v.get("samples_sequence")
        .and_then(|v| v.as_array()).cloned().unwrap_or_default();
    let is_collection = doc["kind"].as_str() == Some("collection");
    let mut reruns: Vec<Value> = Vec::new();
    let mut final_verdict = "PASS".to_string();
    for i in 1..=planned {
        // Sleep one interval per re-run (short intervals in tests).
        let sleep_secs = interval.min(duration);
        std::thread::sleep(std::time::Duration::from_secs(sleep_secs as u64));
        let (rerun_results, rerun_samples, rerun_run_id, rerun_overall) =
            if is_collection {
                // Real re-collection vs the same device/pack, compare
                // baseline = post run. Soak config stripped (no recursion).
                let mut req = doc.get("request").cloned().unwrap_or(json!({}));
                if let Some(o) = req.as_object_mut() {
                    o.remove("soak");
                    o.remove("wait");
                }
                req["stage"] = json!("health");
                req["pre_run_id"] = json!(run_id);
                req["correlation"] = json!(format!("soak:{soak_id}"));
                req["idempotency_key"] = json!(format!("{soak_id}-rerun-{i}"));
                req["wait"] = json!(true);
                let actor = User { name: actor_name.into(), role: actor_role.into(),
                                   token_hash: String::new(), revoked: false };
                let (status, _c, text) = create_collection_run(st, &actor, &req);
                let child: Value = serde_json::from_str(&text).unwrap_or(json!({}));
                if status >= 400 {
                    (vec![json!({"name": "*", "verdict": "UNKNOWN",
                                 "actual": {"error": child["error"]}})],
                     Default::default(), None, "UNKNOWN".to_string())
                } else {
                    let cid = child["id"].as_str().unwrap_or("").to_string();
                    (child["results"].as_array().cloned().unwrap_or_default(),
                     pre_samples_for(st, &cid), Some(cid),
                     child["overall"].as_str().unwrap_or("UNKNOWN").to_string())
                }
            } else {
                // Fixture soak: samples_sequence[i-1] is the re-run
                // sample map (labelled fixture; no device contact).
                let samples = samples_sequence.get((i - 1) as usize)
                    .cloned().unwrap_or(json!({}));
                let pack_id = doc["pack_id"].as_str().unwrap_or("");
                let pack: Value = {
                    let db = st.db.lock().unwrap();
                    db.query_row("SELECT doc FROM packs WHERE id=?1", params![pack_id],
                        |r| r.get::<_, String>(0)).ok()
                        .and_then(|d| serde_json::from_str(&d).ok()).unwrap_or(json!({}))
                };
                let values: Map<String, Value> = doc["intent"]["values"]
                    .as_object().cloned().unwrap_or_default();
                let mut rbody = json!({"stage": "health", "samples": samples});
                rbody = inject_external_samples(st, &pack, &rbody);
                let results = run_checks(&pack, &values, &rbody);
                let overall = overall_verdict(&results);
                let sample_map: std::collections::BTreeMap<String, String> =
                    samples.as_object().cloned().unwrap_or_default().iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect();
                (results.iter().map(|r| json!({"name": r.name, "kind": r.kind,
                    "verdict": r.verdict, "on_fail": r.on_fail, "actual": r.actual,
                    "reason": r.reason})).collect(),
                 sample_map, None, overall)
            };
        let (delta_verdict, deltas) = m5::soak_delta(&baseline, &rerun_results,
            &volatility, &baseline_samples, &rerun_samples);
        reruns.push(json!({"rerun": i, "ts": now(), "run_id": rerun_run_id,
            "overall": rerun_overall, "delta_verdict": delta_verdict,
            "deltas": deltas,
            "tier": if is_collection { "fake-ssh collection re-run" } else { "fixture samples_sequence" }}));
        if delta_verdict == "FAIL" {
            final_verdict = "FAIL".into();
            break; // flap/error/crash proven; stop early
        }
        if delta_verdict == "UNKNOWN" {
            final_verdict = "UNKNOWN".into();
        }
        // Persist progress.
        persist_soak(st, soak_id, run_id, "RUNNING", &final_verdict, &cfg, &reruns);
    }
    persist_soak(st, soak_id, run_id, "COMPLETED", &final_verdict, &cfg, &reruns);
    audit(st, actor_name, "soak-complete",
          &format!("{run_id} soak={soak_id} verdict={final_verdict} verified={} rollback_offered={}",
                   final_verdict == "PASS", final_verdict != "PASS"));
}
fn persist_soak(st: &State, soak_id: &str, run_id: &str, status: &str,
                verdict: &str, cfg: &Value, reruns: &[Value]) {
    {
        let db = st.db.lock().unwrap();
        let _ = db.execute("UPDATE soaks SET status=?1,verdict=?2,reruns_json=?3,updated=?4 WHERE id=?5",
            params![status, verdict, canonical(&json!(reruns)), now(), soak_id]);
    }
    update_run_soak(st, run_id, &json!({"id": soak_id, "status": status,
        "verdict": verdict, "config": cfg, "reruns": reruns,
        "rollback_offered": verdict != "PASS" && status == "COMPLETED",
        "auto_rollback": false,
        "note": "Verified only after soak PASS"}),
        status == "COMPLETED" && verdict == "PASS");
}

// ---------------- Retention purge + backup/restore ----------------
fn retention_purge(st: &State, actor: &str, raw_days: f64, parsed_days: f64,
                   verdict_days: f64, dry_run: bool) -> Value {
    let (raw_cut, parsed_cut, verdict_cut) =
        m5::retention_cutoffs(now(), raw_days, parsed_days, verdict_days);
    let db = st.db.lock().unwrap();
    let count = |sql: &str, cut: i64| -> i64 {
        db.query_row(sql, params![cut], |r| r.get(0)).unwrap_or(0)
    };
    let raw_n = count("SELECT COUNT(*) FROM evidence WHERE created<=?1 AND redacted_enc<>''", raw_cut);
    let parsed_n = count("SELECT COUNT(*) FROM evidence WHERE created<=?1 AND parsed<>'null'", parsed_cut);
    let snap_n = count("SELECT COUNT(*) FROM snapshots WHERE created<=?1", parsed_cut);
    let verdict_n = count("SELECT COUNT(*) FROM runs WHERE created<=?1", verdict_cut);
    if !dry_run {
        // Raw tier: scrub encrypted raw; parsed tier: scrub parsed +
        // snapshots; verdict tier: delete runs + their evidence.
        // Audit is retained (policy), schedule records follow verdicts.
        let _ = db.execute("UPDATE evidence SET redacted_enc='' WHERE created<=?1", params![raw_cut]);
        let _ = db.execute("UPDATE evidence SET parsed='null' WHERE created<=?1", params![parsed_cut]);
        let _ = db.execute("DELETE FROM snapshots WHERE created<=?1", params![parsed_cut]);
        let _ = db.execute("DELETE FROM evidence WHERE run_id IN (SELECT id FROM runs WHERE created<=?1)", params![verdict_cut]);
        let _ = db.execute("DELETE FROM schedule_records WHERE ts<=?1", params![verdict_cut]);
        let _ = db.execute("DELETE FROM runs WHERE created<=?1", params![verdict_cut]);
        let _ = db.execute("INSERT INTO settings(key,value) VALUES('last_retention_purge',?1) ON CONFLICT(key) DO UPDATE SET value=?1",
            params![now().to_string()]);
    }
    drop(db);
    audit(st, actor, "retention-purge",
          &format!("raw_scrubbed={raw_n} parsed_scrubbed={parsed_n} snapshots_deleted={snap_n} verdict_runs_deleted={verdict_n} days={raw_days}/{parsed_days}/{verdict_days} dry_run={dry_run}"));
    json!({"raw_scrubbed": raw_n, "parsed_scrubbed": parsed_n,
           "snapshots_deleted": snap_n, "verdict_runs_deleted": verdict_n,
           "retention_days": {"raw": raw_days, "parsed": parsed_days, "verdicts": verdict_days},
           "defaults_days": {"raw": st.retention.0, "parsed": st.retention.1, "verdicts": st.retention.2},
           "dry_run": dry_run, "audit_retained": true})
}
fn maybe_retention_purge(st: &State) {
    let last: i64 = get_setting(st, "last_retention_purge")
        .and_then(|v| v.parse().ok()).unwrap_or(0);
    if last == 0 {
        set_setting(st, "last_retention_purge", &now().to_string());
        return;
    }
    if now() - last >= 86400 {
        let _ = retention_purge(st, "scheduled:retention",
            st.retention.0 as f64, st.retention.1 as f64, st.retention.2 as f64, false);
    }
}
fn backup_db_file(db_path: &Path, out: &Path) -> Result<(), String> {
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if out.exists() {
        std::fs::remove_file(out).map_err(|e| e.to_string())?;
    }
    let conn = Connection::open(db_path).map_err(|e| e.to_string())?;
    let escaped = out.to_string_lossy().replace('\'', "''");
    conn.execute_batch(&format!("VACUUM INTO '{escaped}'"))
        .map_err(|e| format!("backup vacuum: {e}"))?;
    Ok(())
}
fn restore_db_file(db_path: &Path, from: &Path, force: bool) -> Result<(), String> {
    if !from.exists() {
        return Err(format!("backup file {} not found", from.display()));
    }
    // Validate it is a ForgeWitness SQLite DB before replacing.
    {
        let conn = Connection::open(from).map_err(|e| e.to_string())?;
        let ok: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if ok != "ok" {
            return Err(format!("backup integrity_check: {ok}"));
        }
        let tables: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('packs','runs','evidence')",
            [], |r| r.get(0)).map_err(|e| e.to_string())?;
        if tables < 3 {
            return Err("backup does not look like a ForgeWitness DB (packs/runs/evidence missing)".into());
        }
    }
    if db_path.exists() && !force {
        return Err("target DB exists: stop serve and pass --force to replace it".into());
    }
    if let Some(parent) = db_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    // Remove WAL sidecars so stale WAL cannot replay over the restore.
    for suffix in ["-wal", "-shm"] {
        let side = PathBuf::from(format!("{}{suffix}", db_path.display()));
        let _ = std::fs::remove_file(side);
    }
    std::fs::copy(from, db_path).map_err(|e| e.to_string())?;
    Ok(())
}
fn apply_backup_config(db_path: &Path, cfg_path: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(cfg_path).map_err(|e| e.to_string())?;
    let cfg: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let conn = Connection::open(db_path).map_err(|e| e.to_string())?;
    let _ = conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT);");
    if let Some(settings) = cfg["settings"].as_object() {
        for (k, v) in settings {
            if let Some(v) = v.as_str() {
                let _ = conn.execute(
                    "INSERT INTO settings(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=?2",
                    params![k, v]);
            }
        }
    }
    Ok(())
}
fn admin_backup(st: &State, actor: &str, body_v: &Value) -> Result<Value, String> {
    let backup_dir = std::env::var("FORGEWITNESS_BACKUP_DIR").map(PathBuf::from)
        .unwrap_or_else(|_| st.db_path.parent().map(|p| p.join("backups"))
            .unwrap_or_else(|| PathBuf::from("backups")));
    let name = body_v.get("name").and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("forgewitness-backup-{}", now()));
    if name.is_empty() || name.len() > 80
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        || name.contains("..")
    {
        return Err("backup name must be [A-Za-z0-9._-] (file under backup dir only)".into());
    }
    std::fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;
    let db_out = backup_dir.join(format!("{name}.db"));
    // VACUUM INTO from the live connection (consistent snapshot).
    {
        let db = st.db.lock().unwrap();
        if db_out.exists() {
            std::fs::remove_file(&db_out).map_err(|e| e.to_string())?;
        }
        let escaped = db_out.to_string_lossy().replace('\'', "''");
        db.execute_batch(&format!("VACUUM INTO '{escaped}'"))
            .map_err(|e| format!("backup vacuum: {e}"))?;
    }
    let users: Vec<Value> = load_users(&st.users_path).unwrap_or_default().iter()
        .map(|u| json!({"name": u.name, "role": u.role, "revoked": u.revoked}))
        .collect();
    let mut settings = Map::new();
    for k in ["forgeprobe_base_url", "forgeprobe_token_ref", "last_retention_purge"] {
        if let Some(v) = get_setting(st, k) {
            settings.insert(k.into(), json!(v));
        }
    }
    let config = json!({"version": VERSION, "contract": CONTRACT, "created": now(),
        "retention_days": {"raw": st.retention.0, "parsed": st.retention.1, "verdicts": st.retention.2},
        "schedule_min_interval_secs": st.schedule_min_interval_secs,
        "schedule_rate_budget_per_hour": st.schedule_rate_budget_per_hour,
        "settings": Value::Object(settings),
        "forgeprobe": forgeprobe_config(st),
        "schedules": list_schedules(st),
        "users": users,
        "note": "DB backup + config. Token values and evidence key are never in the backup: restore needs the same vault evidence key and the users file (names/roles listed, hashes excluded)"});
    let cfg_out = backup_dir.join(format!("{name}.config.json"));
    std::fs::write(&cfg_out, serde_json::to_string_pretty(&config).unwrap())
        .map_err(|e| e.to_string())?;
    audit(st, actor, "backup", &format!("{name} db+config"));
    Ok(json!({"backup_db": db_out.to_string_lossy(), "backup_config": cfg_out.to_string_lossy(),
              "name": name, "config": config,
              "restore": "stop serve, then: forgewitness restore --db <db> --from <backup_db> --config <backup_config> --force"}))
}

const GUI: &str = include_str!("gui.html");
