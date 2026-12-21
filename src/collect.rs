//! ForgeWitness read-only SSH collection (M2, extended M3).
//!
//! Transport choice: the system OpenSSH client (`ssh` + `ssh-keyscan`),
//! not russh/ssh2. russh 0.54/0.66 crates exist in the local registry,
//! but they pull an async runtime into a deliberately synchronous,
//! dependency-light binary; OpenSSH gives audited strict host-key
//! checking (`StrictHostKeyChecking=yes` against a pinned known_hosts
//! file we write per session) and is replaceable in tests by a scripted
//! fake shim via `FORGEWITNESS_SSH_BIN` / `FORGEWITNESS_SSH_KEYSCAN_BIN`.
//! Honest label: M2 is proven against the fake shim only. No real device
//! has been contacted; real-device claims wait for M3 lab capture.
//!
//! Safety invariants (plan 11A A1/A2/A6):
//! - Only catalogue-expanded commands reach ssh (validation in lib.rs,
//!   unchanged). This module never builds command text.
//! - Host key: explicit audited enrollment of a SHA256 fingerprint by an
//!   operator. Collection first probes the presented key with
//!   ssh-keyscan (pre-auth), compares its fingerprint to the pin, and
//!   refuses BEFORE any auth attempt on mismatch or missing pin.
//!   There is no TOFU and no auto-enrollment path anywhere.
//! - Credentials by reference only (env:/file:/vault:). The secret value
//!   is resolved in memory, handed to the ssh child via its environment
//!   for SSH_ASKPASS (or an identity-file path), scrubbed from any
//!   output, and never stored, logged, or put in evidence.
//! - Auth failure is UNKNOWN, never PASS/FAIL, and feeds a per-credential
//!   circuit breaker (bounded failures -> cooldown, visible state).

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

// ---------------- base64 (small, no new dependency) -----------------------
const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}
pub fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut vals = Vec::new();
    for c in s.chars() {
        if c == '=' { break; }
        let v = B64.iter().position(|&x| x as char == c).ok_or("bad base64")? as u32;
        vals.push(v);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        let mut n: u32 = 0;
        for i in 0..4 { n = (n << 6) | chunk.get(i).copied().unwrap_or(0); }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 { out.push((n >> 8) as u8); }
        if chunk.len() > 3 { out.push(n as u8); }
    }
    Ok(out)
}
/// OpenSSH fingerprint format: `SHA256:<base64(sha256(keyblob))>` unpadded.
pub fn fingerprint_of_blob_b64(blob_b64: &str) -> Result<String, String> {
    let blob = b64_decode(blob_b64)?;
    let mut h = Sha256::new();
    h.update(&blob);
    Ok(format!("SHA256:{}", b64_encode(&h.finalize()).trim_end_matches('=')))
}
pub fn valid_fingerprint(fp: &str) -> bool {
    // SHA256: + 43 base64 chars (unpadded) — accept padded too.
    if let Some(rest) = fp.strip_prefix("SHA256:") {
        let rest = rest.trim_end_matches('=');
        rest.len() == 43 && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/')
    } else { false }
}

// ---------------- Device registry model -----------------------------------
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Device {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub vendor: String, // eos|iosxe|junos|fortios
    pub credential_ref: String, // env:NAME | file:/path | vault:path (never a value)
    pub host_key_fingerprint: Option<String>,
    pub host_key_status: String, // not_enrolled|enrolled
    pub created: i64,
    pub updated: i64,
    pub actor: String,
}
fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}
fn valid_host(s: &str) -> bool {
    // Hostname or IP literal only. Leading '-' would be an ssh option;
    // '@', ':', '/', whitespace, shell chars are all refused.
    if s.is_empty() || s.len() > 253 || s.starts_with('-') || s.starts_with('.') { return false; }
    if s.parse::<std::net::IpAddr>().is_ok() { return true; }
    s.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63
            && !label.starts_with('-') && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}
/// Parse + validate a credential *reference*. Values are never accepted.
pub fn parse_credential_ref(r: &str) -> Result<(String, String), String> {
    if let Some(name) = r.strip_prefix("env:") {
        if !name.is_empty() && name.len() <= 128
            && name.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            && !name.chars().next().unwrap().is_ascii_digit() {
            return Ok(("env".into(), name.into()));
        }
        return Err("credential_ref env:NAME must be an env var name".into());
    }
    if let Some(path) = r.strip_prefix("file:") {
        if path.starts_with('/') && !path.contains(char::is_whitespace) && path.len() <= 512 {
            return Ok(("file".into(), path.into()));
        }
        return Err("credential_ref file:/abs/path required".into());
    }
    if let Some(path) = r.strip_prefix("vault:") {
        // Vault abstraction: resolved under FORGEWITNESS_VAULT_DIR when a
        // vault mount is configured; otherwise explicitly unresolved.
        if !path.is_empty() && path.len() <= 256
            && path.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '/' | '.'))
            && !path.contains("..") {
            return Ok(("vault".into(), path.into()));
        }
        return Err("credential_ref vault:path invalid".into());
    }
    Err("credential_ref must be env:NAME, file:/abs/path, or vault:path (reference only, never a secret value)".into())
}
/// Validate device create/update input. Raw secret fields are banned.
pub fn validate_device_input(v: &Value) -> Result<(String, String, u16, String, String), String> {
    let obj = v.as_object().ok_or("device must be object")?;
    for k in obj.keys() {
        if matches!(k.as_str(), "password" | "passwd" | "secret" | "token" | "private_key" | "credential" | "command" | "command_text" | "cmd" | "shell" | "exec") {
            return Err(format!("field '{k}' banned: credentials by reference only, commands catalogue only"));
        }
    }
    let name = obj.get("name").and_then(|x| x.as_str()).ok_or("device.name required")?;
    if !valid_name(name) { return Err("device.name invalid (alnum - _ . , <=64)".into()); }
    let host = obj.get("host").and_then(|x| x.as_str()).ok_or("device.host required")?;
    if !valid_host(host) { return Err("device.host must be hostname or IP literal".into()); }
    let port = obj.get("port").and_then(|x| x.as_u64()).unwrap_or(22);
    if port == 0 || port > 65535 { return Err("device.port 1..65535".into()); }
    let vendor = obj.get("vendor").and_then(|x| x.as_str()).ok_or("device.vendor required")?;
    if !crate::VENDORS.contains(&vendor) { return Err("device.vendor must be eos|iosxe|junos|fortios".into()); }
    let cred = obj.get("credential_ref").and_then(|x| x.as_str()).ok_or("device.credential_ref required")?;
    parse_credential_ref(cred)?;
    Ok((name.into(), host.into(), port as u16, vendor.into(), cred.into()))
}

// ---------------- Credential resolution (by reference, in memory) ---------
pub struct Credential {
    pub username: String,
    pub password: Option<String>,
    pub identity_file: Option<String>,
}
impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Credential {{ username: {:?}, password: [REDACTED], identity_file: {:?} }}",
               self.username, self.identity_file)
    }
}
fn parse_credential_material(material: &str) -> Result<Credential, String> {
    let material = material.trim();
    if material.is_empty() { return Err("credential material empty".into()); }
    if material.starts_with('{') {
        let v: Value = serde_json::from_str(material).map_err(|_| "credential JSON invalid")?;
        let username = v.get("username").and_then(|x| x.as_str()).ok_or("credential.username required")?;
        if !valid_name(username) { return Err("credential username invalid".into()); }
        let password = v.get("password").and_then(|x| x.as_str()).map(|s| s.to_string());
        let identity_file = v.get("identity_file").and_then(|x| x.as_str()).map(|s| s.to_string());
        if password.is_none() && identity_file.is_none() {
            return Err("credential needs password or identity_file".into());
        }
        return Ok(Credential { username: username.into(), password, identity_file });
    }
    // Plain form: username:password (split on first ':')
    match material.split_once(':') {
        Some((u, p)) if valid_name(u) && !p.is_empty() =>
            Ok(Credential { username: u.into(), password: Some(p.into()), identity_file: None }),
        _ => Err("credential material must be JSON {username,password|identity_file} or username:password".into()),
    }
}
pub fn resolve_credential(credential_ref: &str) -> Result<Credential, String> {
    let (kind, target) = parse_credential_ref(credential_ref)?;
    let material = match kind.as_str() {
        "env" => std::env::var(&target)
            .map_err(|_| format!("credential env var {target} not set"))?,
        "file" => std::fs::read_to_string(&target)
            .map_err(|_| "credential file unreadable".to_string())?,
        "vault" => {
            let dir = std::env::var("FORGEWITNESS_VAULT_DIR")
                .map_err(|_| "vault reference unresolved: FORGEWITNESS_VAULT_DIR not configured (no vault mounted)".to_string())?;
            std::fs::read_to_string(format!("{}/{}", dir.trim_end_matches('/'), target))
                .map_err(|_| "vault reference unresolved: entry not found".to_string())?
        }
        _ => unreachable!(),
    };
    parse_credential_material(&material)
}
/// Scrub the exact secret value from any text before persistence (A2),
/// on top of the pattern redaction in lib.rs.
pub fn scrub_secret(text: &str, cred: Option<&Credential>) -> String {
    let mut out = text.to_string();
    if let Some(pw) = cred.and_then(|c| c.password.as_ref()) {
        if pw.len() >= 4 { out = out.replace(pw.as_str(), "[REDACTED]"); }
    }
    out
}

// ---------------- Circuit breaker (per credential ref) --------------------
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Breaker {
    pub credential_ref: String,
    pub failures: i64,
    pub cooldown_until: i64,
    pub state: String, // closed|open
    pub last_error: String,
    pub updated: i64,
}
pub fn breaker_state(failures: i64, cooldown_until: i64, threshold: i64, now: i64) -> &'static str {
    if failures >= threshold && cooldown_until > now { "open" } else { "closed" }
}
/// Returns (new_failures, new_cooldown_until) after an auth failure.
pub fn breaker_on_auth_failure(failures: i64, threshold: i64, cooldown_secs: i64, now: i64) -> (i64, i64) {
    let f = failures + 1;
    if f >= threshold { (f, now + cooldown_secs) } else { (f, 0) }
}

// ---------------- SSH transport -------------------------------------------
#[derive(Clone, Debug)]
pub struct SshConfig {
    pub ssh_bin: String,
    pub keyscan_bin: String,
    pub host: String,
    pub port: u16,
    pub timeout_secs: u64,
}
impl SshConfig {
    pub fn from_env(host: &str, port: u16, timeout_secs: u64) -> Self {
        SshConfig {
            ssh_bin: std::env::var("FORGEWITNESS_SSH_BIN").unwrap_or_else(|_| "ssh".into()),
            keyscan_bin: std::env::var("FORGEWITNESS_SSH_KEYSCAN_BIN").unwrap_or_else(|_| "ssh-keyscan".into()),
            host: host.into(), port, timeout_secs: timeout_secs.clamp(1, 60),
        }
    }
}
#[derive(Debug, Clone, PartialEq)]
pub enum CollectError {
    HostKeyNotEnrolled,
    HostKeyMismatch { pinned: String, presented: String },
    AuthFailure,
    Timeout,
    Cancelled,
    Transport(String),
    Credential(String),
    CircuitOpen,
}
impl CollectError {
    pub fn kind(&self) -> &'static str {
        match self {
            CollectError::HostKeyNotEnrolled => "host_key_not_enrolled",
            CollectError::HostKeyMismatch { .. } => "host_key_mismatch",
            CollectError::AuthFailure => "auth_failure",
            CollectError::Timeout => "timeout",
            CollectError::Cancelled => "cancelled",
            CollectError::Transport(_) => "transport",
            CollectError::Credential(_) => "credential",
            CollectError::CircuitOpen => "circuit_open",
        }
    }
    pub fn message(&self) -> String {
        match self {
            CollectError::HostKeyNotEnrolled =>
                "host key not enrolled: explicit audited enrollment required (no auto-TOFU)".into(),
            CollectError::HostKeyMismatch { pinned, presented } =>
                format!("host key mismatch: pinned {pinned} presented {presented}; refused before auth"),
            CollectError::AuthFailure => "ssh authentication failed".into(),
            CollectError::Timeout => "ssh collection timed out".into(),
            CollectError::Cancelled => "collection cancelled".into(),
            CollectError::Transport(m) => format!("ssh transport: {m}"),
            CollectError::Credential(m) => format!("credential: {m}"),
            CollectError::CircuitOpen =>
                "credential circuit breaker open (cooldown after repeated auth failures); no ssh attempted".into(),
        }
    }
    /// Errors after which retrying in a convergence loop is pointless or
    /// harmful (credential hammering / trust violation).
    pub fn fatal_for_run(&self) -> bool {
        matches!(self, CollectError::HostKeyNotEnrolled | CollectError::HostKeyMismatch { .. }
            | CollectError::AuthFailure | CollectError::CircuitOpen | CollectError::Credential(_)
            | CollectError::Cancelled)
    }
}
fn run_bounded(mut cmd: Command, timeout: Duration, cancel: &dyn Fn() -> bool)
    -> Result<(i32, String, String), CollectError> {
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| CollectError::Transport(format!("spawn failed: {e}")))?;
    let mut out_pipe = child.stdout.take().unwrap();
    let mut err_pipe = child.stderr.take().unwrap();
    let out_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = out_pipe.by_ref().take(1_048_576).read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).to_string()
    });
    let err_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = err_pipe.by_ref().take(65_536).read_to_end(&mut buf);
        String::from_utf8_lossy(&buf).to_string()
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if cancel() {
                    let _ = child.kill(); let _ = child.wait();
                    return Err(CollectError::Cancelled);
                }
                if start.elapsed() > timeout {
                    let _ = child.kill(); let _ = child.wait();
                    return Err(CollectError::Timeout);
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(CollectError::Transport(e.to_string())),
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    Ok((status.code().unwrap_or(-1), stdout, stderr))
}
/// Probe the presented host key pre-auth via ssh-keyscan.
/// Returns (fingerprint, known_hosts_line). Never enrolls anything.
pub fn probe_host_key(cfg: &SshConfig, cancel: &dyn Fn() -> bool)
    -> Result<(String, String), CollectError> {
    let mut cmd = Command::new(&cfg.keyscan_bin);
    cmd.args(["-p", &cfg.port.to_string(), "-T", &cfg.timeout_secs.to_string(), &cfg.host]);
    let (code, stdout, stderr) = run_bounded(cmd, Duration::from_secs(cfg.timeout_secs + 2), cancel)?;
    for line in stdout.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 && !line.starts_with('#') {
            let fp = fingerprint_of_blob_b64(parts[2])
                .map_err(|e| CollectError::Transport(format!("bad host key blob: {e}")))?;
            return Ok((fp, line.trim().to_string()));
        }
    }
    Err(CollectError::Transport(format!(
        "host key probe failed (exit {code}): {}", stderr.trim().chars().take(200).collect::<String>())))
}
/// Strict ssh argument vector. `command` is a catalogue-expanded string
/// passed as ONE argv element (no local shell ever sees it).
pub fn ssh_args(cfg: &SshConfig, cred: &Credential, known_hosts_path: &str, command: &str) -> Vec<String> {
    let mut a: Vec<String> = vec![
        "-T".into(),
        "-p".into(), cfg.port.to_string(),
        "-l".into(), cred.username.clone(),
        "-o".into(), "StrictHostKeyChecking=yes".into(),
        "-o".into(), format!("UserKnownHostsFile={known_hosts_path}"),
        "-o".into(), "GlobalKnownHostsFile=/dev/null".into(),
        "-o".into(), format!("ConnectTimeout={}", cfg.timeout_secs),
        "-o".into(), "ConnectionAttempts=1".into(),
        "-o".into(), "ClearAllForwardings=yes".into(),
        "-o".into(), "ForwardAgent=no".into(),
        "-o".into(), "ForwardX11=no".into(),
        "-o".into(), "LogLevel=ERROR".into(),
    ];
    if let Some(id) = &cred.identity_file {
        a.extend(["-i".into(), id.clone(),
                  "-o".into(), "IdentitiesOnly=yes".into(),
                  "-o".into(), "BatchMode=yes".into(),
                  "-o".into(), "PreferredAuthentications=publickey".into()]);
    } else {
        a.extend(["-o".into(), "PreferredAuthentications=password,keyboard-interactive".into(),
                  "-o".into(), "NumberOfPasswordPrompts=1".into(),
                  "-o".into(), "PubkeyAuthentication=no".into()]);
    }
    a.push(cfg.host.clone());
    a.push(command.into());
    a
}
struct TempDir(std::path::PathBuf);
impl TempDir {
    fn new() -> Result<Self, CollectError> {
        let dir = std::env::temp_dir().join(format!(
            "forgewitness-ssh-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .unwrap().as_nanos()));
        std::fs::create_dir_all(&dir).map_err(|e| CollectError::Transport(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        Ok(TempDir(dir))
    }
}
impl Drop for TempDir {
    fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
}
/// Remote command string: catalogue session-setup (pagination
/// exception, A1) precedes the catalogue command in the SAME SSH
/// session/exec, newline-separated. Both parts come only from the
/// catalogue — never from API/GUI/user input. Real-device exec-channel
/// behaviour for multi-line commands is vendor-dependent and remains
/// lab-verification owed; proven here vs the fake ssh shim.
pub fn remote_command(session_setup: Option<&str>, command: &str) -> String {
    match session_setup {
        Some(setup) if !setup.is_empty() => format!("{setup}\n{command}"),
        _ => command.to_string(),
    }
}
/// Collect one catalogue command over SSH with pinned host key.
/// Refuses before auth on missing pin / mismatch. Output is scrubbed of
/// the credential value; pattern redaction happens in the engine (A2).
pub fn collect_command(cfg: &SshConfig, cred: &Credential, pinned: Option<&str>,
                       command: &str, cancel: &dyn Fn() -> bool)
    -> Result<String, CollectError> {
    collect_command_with_setup(cfg, cred, pinned, None, command, cancel)
}
pub fn collect_command_with_setup(cfg: &SshConfig, cred: &Credential,
                       pinned: Option<&str>, session_setup: Option<&str>,
                       command: &str, cancel: &dyn Fn() -> bool)
    -> Result<String, CollectError> {
    let pinned = pinned.ok_or(CollectError::HostKeyNotEnrolled)?;
    let (presented, kh_line) = probe_host_key(cfg, cancel)?;
    if presented.trim_end_matches('=') != pinned.trim_end_matches('=') {
        return Err(CollectError::HostKeyMismatch {
            pinned: pinned.into(), presented });
    }
    let tmp = TempDir::new()?;
    let kh_path = tmp.0.join("known_hosts");
    std::fs::write(&kh_path, format!("{kh_line}\n"))
        .map_err(|e| CollectError::Transport(e.to_string()))?;
    let mut cmd = Command::new(&cfg.ssh_bin);
    cmd.args(ssh_args(cfg, cred, &kh_path.to_string_lossy(),
                      &remote_command(session_setup, command)));
    if cred.identity_file.is_none() {
        // Password reaches ssh only via child env + askpass helper that
        // contains no secret. Never argv, never disk.
        let askpass = tmp.0.join("askpass.sh");
        std::fs::write(&askpass, "#!/bin/sh\nprintf %s \"$FORGEWITNESS_SSH_PASSWORD\"\n")
            .map_err(|e| CollectError::Transport(e.to_string()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&askpass, std::fs::Permissions::from_mode(0o700));
        }
        cmd.env("SSH_ASKPASS", &askpass)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("FORGEWITNESS_SSH_PASSWORD", cred.password.clone().unwrap_or_default());
    }
    let (code, stdout, stderr) = run_bounded(cmd, Duration::from_secs(cfg.timeout_secs + 5), cancel)?;
    let stderr_scrubbed = scrub_secret(&stderr, Some(cred));
    if code == 0 {
        if stdout.len() > crate::MAX_SAMPLE_BYTES {
            return Err(CollectError::Transport("device output too large".into()));
        }
        return Ok(scrub_secret(&stdout, Some(cred)));
    }
    let low = stderr_scrubbed.to_lowercase();
    if low.contains("permission denied") || low.contains("authentication failed") {
        return Err(CollectError::AuthFailure);
    }
    if low.contains("host key verification failed")
        || low.contains("remote host identification has changed") {
        return Err(CollectError::HostKeyMismatch {
            pinned: pinned.into(), presented });
    }
    Err(CollectError::Transport(format!(
        "ssh exit {code}: {}", stderr_scrubbed.trim().chars().take(300).collect::<String>())))
}
pub fn device_json(d: &Device, breaker: Option<&Breaker>) -> Value {
    json!({
        "id": d.id, "name": d.name, "host": d.host, "port": d.port,
        "vendor": d.vendor, "credential_ref": d.credential_ref,
        "host_key_fingerprint": d.host_key_fingerprint,
        "host_key_status": d.host_key_status,
        "created": d.created, "updated": d.updated, "actor": d.actor,
        "credential_breaker": breaker.map(|b| json!({
            "credential_ref": b.credential_ref, "failures": b.failures,
            "cooldown_until": b.cooldown_until, "state": b.state,
            "last_error": b.last_error, "updated": b.updated })),
        "tier": crate::TIER,
    })
}
