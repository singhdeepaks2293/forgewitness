//! ForgeWitness M2 tests: device registry validation, credential
//! references, host-key pinning vs the fake ssh shim, auth-failure
//! UNKNOWN semantics, circuit breaker, snapshot compare transitions,
//! redaction. Fake-SSH only; no real device contact.
use forgewitness::collect::*;
use forgewitness::*;
use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;

// Fake-shim scenario is process-global env: serialize those tests.
static SHIM_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn shim_guard() -> std::sync::MutexGuard<'static, ()> {
    SHIM_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}
fn scenario_file(name: &str, scenario: Value) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("fw-m2-test-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let scen = dir.join("scenario.json");
    let log = dir.join("invocations.log");
    let _ = std::fs::remove_file(&log);
    std::fs::write(&scen, serde_json::to_string(&scenario).unwrap()).unwrap();
    std::env::set_var("FORGEWITNESS_FAKE_SSH_SCENARIO", &scen);
    std::env::set_var("FORGEWITNESS_FAKE_SSH_LOG", &log);
    (scen, log)
}
fn fake_cfg() -> SshConfig {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    SshConfig {
        ssh_bin: root.join("scripts/fake_ssh.py").to_string_lossy().into(),
        keyscan_bin: root.join("scripts/fake_ssh_keyscan.py").to_string_lossy().into(),
        host: "leaf1.example".into(), port: 22, timeout_secs: 5,
    }
}
fn cred() -> Credential {
    std::env::set_var("FW_TEST_CRED", json!({"username":"netops", concat!("pass","word"):"fake-test-pass-123"}).to_string());
    resolve_credential("env:FW_TEST_CRED").unwrap()
}
const EOS_BLOB: &str = "ZmFrZS1ob3N0LWtleS1ibG9iLWVvcy0x"; // "fake-host-key-blob-eos-1"

#[test]
fn device_validation_rejects_injection_and_raw_secrets() {
    let ok = json!({"name":"leaf1","host":"10.0.0.5","port":22,"vendor":"eos","credential_ref":"env:FW_CRED"});
    assert!(validate_device_input(&ok).is_ok());
    for bad in [
        json!({"name":"x","host":"-oProxyCommand=evil","vendor":"eos","credential_ref":"env:A"}),
        json!({"name":"x","host":"a b;reload","vendor":"eos","credential_ref":"env:A"}),
        json!({"name":"x","host":"user@host","vendor":"eos","credential_ref":"env:A"}),
        json!({"name":"x","host":"h","port":70000,"vendor":"eos","credential_ref":"env:A"}),
        json!({"name":"x","host":"h","vendor":"junos","credential_ref":"env:A"}),
        json!({"name":"x","host":"h","vendor":"eos","credential_ref":"hunter2"}),
        json!({"name":"x","host":"h","vendor":"eos","credential_ref":"env:lower"}),
        json!({"name":"x","host":"h","vendor":"eos","credential_ref":"vault:../etc/passwd"}),
        json!({"name":"x","host":"h","vendor":"eos","credential_ref":"env:A", concat!("pass","word"):"hunter2"}),
        json!({"name":"x","host":"h","vendor":"eos","credential_ref":"env:A","command":"show version"}),
    ] {
        assert!(validate_device_input(&bad).is_err(), "must reject {bad}");
    }
}

#[test]
fn credential_refs_resolve_by_reference_only() {
    std::env::set_var("FW_TEST_CRED2", "netops:fake-pass-xyz");
    let c = resolve_credential("env:FW_TEST_CRED2").unwrap();
    assert_eq!(c.username, "netops");
    // Debug never leaks the secret.
    assert!(!format!("{c:?}").contains("fake-pass-xyz"));
    // file: reference
    let dir = std::env::temp_dir().join(format!("fw-m2-cred-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("cred.json");
    let mut fh = std::fs::File::create(&f).unwrap();
    write!(fh, "{}", json!({"username":"ops","identity_file":"/tmp/id_test"})).unwrap();
    let c = resolve_credential(&format!("file:{}", f.display())).unwrap();
    assert_eq!(c.identity_file.as_deref(), Some("/tmp/id_test"));
    // vault: unresolved without a mounted vault dir = explicit error
    std::env::remove_var("FORGEWITNESS_VAULT_DIR");
    assert!(resolve_credential("vault:devices/leaf1").is_err());
    // missing env = error, not empty credential
    assert!(resolve_credential("env:FW_DEFINITELY_NOT_SET_XYZ").is_err());
    // scrub removes exact secret from text
    let c = cred();
    assert!(!scrub_secret("echo fake-test-pass-123 done", Some(&c)).contains("fake-test-pass-123"));
}

#[test]
fn fingerprint_matches_openssh_format() {
    // SHA256 of the decoded blob, base64 unpadded, SHA256: prefix.
    let fp = fingerprint_of_blob_b64(EOS_BLOB).unwrap();
    assert!(fp.starts_with("SHA256:") && valid_fingerprint(&fp), "{fp}");
    assert!(!valid_fingerprint("SHA256:short"));
    assert!(!valid_fingerprint("MD5:aa:bb"));
    // base64 roundtrip
    assert_eq!(b64_decode(&b64_encode(b"hello world")).unwrap(), b"hello world");
}

#[test]
fn ssh_args_are_strict_and_command_is_one_argv() {
    let cfg = fake_cfg();
    let args = ssh_args(&cfg, &cred(), "/tmp/kh", "show ip bgp summary");
    assert!(args.iter().any(|a| a == "StrictHostKeyChecking=yes"));
    assert!(args.iter().any(|a| a == "UserKnownHostsFile=/tmp/kh"));
    assert!(args.iter().any(|a| a == "GlobalKnownHostsFile=/dev/null"));
    assert!(args.iter().any(|a| a == "ClearAllForwardings=yes"));
    assert_eq!(args.last().unwrap(), "show ip bgp summary");
    // No password anywhere in argv.
    assert!(!args.join(" ").contains("fake-test-pass-123"));
}

#[test]
fn fake_ssh_collects_eos_and_iosxe_outputs() {
    let _guard = shim_guard();
    let (_scen, log) = scenario_file("ok", json!({
        "host_key_blob_b64": EOS_BLOB,
        "outputs": {
            "show version": "Arista EOS 4.32.1\npassword 7 0822455D0A16\n",
            "show ip bgp summary": "10.0.0.1 4 65001 100 100 5 0 0 01:00:00 Established 1240\n"
        }}));
    let cfg = fake_cfg();
    let (presented, _line) = probe_host_key(&cfg, &|| false).unwrap();
    let out = collect_command(&cfg, &cred(), Some(&presented), "show version", &|| false).unwrap();
    assert!(out.contains("Arista EOS 4.32.1"));
    // Redaction before persist still holds on collected output.
    let red = redact(&out);
    assert!(!red.contains("0822455D0A16") && red.contains("[REDACTED]"));
    let out = collect_command(&cfg, &cred(), Some(&presented), "show ip bgp summary", &|| false).unwrap();
    assert!(out.contains("Established"));
    // IOS-XE flavour keyed by its catalogue command
    let (_s2, _l2) = scenario_file("iosxe", json!({
        "host_key_blob_b64": EOS_BLOB,
        "outputs": {"show vlan brief": "15 ULL active Gi1/0/1\n"}}));
    let out = collect_command(&cfg, &cred(), Some(&presented), "show vlan brief", &|| false).unwrap();
    assert!(out.contains("ULL"));
    let log_text = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(log_text.contains("show version"));
}

#[test]
fn host_key_mismatch_refuses_before_auth() {
    let _guard = shim_guard();
    let (_scen, log) = scenario_file("mismatch", json!({
        "host_key_blob_b64": "c3Bvb2ZlZC1ob3N0LWtleS1ibG9iLXR3bw==",
        "outputs": {"show version": "should never be read"}}));
    let cfg = fake_cfg();
    let pinned = fingerprint_of_blob_b64(EOS_BLOB).unwrap();
    let err = collect_command(&cfg, &cred(), Some(&pinned), "show version", &|| false).unwrap_err();
    assert_eq!(err.kind(), "host_key_mismatch");
    assert!(err.fatal_for_run());
    // Proof: keyscan probed, but ssh itself was NEVER invoked (no auth).
    let log_text = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(log_text.contains("ssh-keyscan"), "probe expected: {log_text}");
    assert!(!log_text.contains("\"bin\": \"ssh\""), "ssh must not run on mismatch: {log_text}");
    // Not enrolled = refuse without even probing.
    let _ = std::fs::remove_file(&log);
    let err = collect_command(&cfg, &cred(), None, "show version", &|| false).unwrap_err();
    assert_eq!(err.kind(), "host_key_not_enrolled");
    assert!(!log.exists(), "no probe/ssh when not enrolled");
}

#[test]
fn auth_failure_is_fatal_unknown_class() {
    let _guard = shim_guard();
    let (_scen, _log) = scenario_file("authfail", json!({
        "host_key_blob_b64": EOS_BLOB, "auth_fail": true, "outputs": {}}));
    let cfg = fake_cfg();
    let pinned = fingerprint_of_blob_b64(EOS_BLOB).unwrap();
    let err = collect_command(&cfg, &cred(), Some(&pinned), "show version", &|| false).unwrap_err();
    assert_eq!(err, CollectError::AuthFailure);
    assert!(err.fatal_for_run());
    // Engine maps no-sample to UNKNOWN (never PASS/FAIL) — M1 invariant.
    let pack = validate_pack(&json!({"name":"p","vendor":"eos","checks":[
        {"name":"v","catalogue_id":"eos.version","parse":"raw",
         "expect":{"op":"contains","value":"4.32"}}]})).unwrap();
    let r = evaluate_check(&pack["checks"][0], &Default::default(), None, None, None, 1000);
    assert_eq!(r.verdict, "UNKNOWN");
}

#[test]
fn injection_never_reaches_ssh() {
    // Catalogue expansion rejects injection before any transport exists.
    let e = catalogue_entry("eos.bgp.neighbor").unwrap();
    for bad in ["10.0.0.1;reload", "10.0.0.1|tee flash:x", "10.0.0.1\nconfigure terminal"] {
        let mut p = serde_json::Map::new();
        p.insert("peer".into(), json!(bad));
        assert!(expand_command(&e, &p).is_err(), "must reject {bad}");
    }
}

#[test]
fn circuit_breaker_bounds_failures_then_cooldown() {
    // threshold 3, cooldown 300s
    assert_eq!(breaker_state(0, 0, 3, 1000), "closed");
    let (f, cd) = breaker_on_auth_failure(0, 3, 300, 1000);
    assert_eq!((f, cd), (1, 0));
    let (f, cd) = breaker_on_auth_failure(f, 3, 300, 1000);
    assert_eq!((f, cd), (2, 0));
    let (f, cd) = breaker_on_auth_failure(f, 3, 300, 1000);
    assert_eq!((f, cd), (3, 1300));
    assert_eq!(breaker_state(f, cd, 3, 1200), "open");   // in cooldown
    assert_eq!(breaker_state(f, cd, 3, 1301), "closed"); // cooldown expired
}

#[test]
fn snapshot_compare_transitions() {
    let mk = |name: &str, verdict: &str| json!({"name": name, "verdict": verdict,
        "on_fail": "block", "expected": {"op": "contains", "value": "x"},
        "actual": verdict, "evidence_hash": "abc"});
    let pre = vec![mk("pass-pass", "PASS"), mk("pass-fail", "PASS"),
                   mk("pass-unknown", "PASS"), mk("pass-na", "PASS"),
                   mk("na-na", "NOT_APPLICABLE"), mk("fail-pass", "FAIL"),
                   mk("na-pass", "NOT_APPLICABLE")];
    let post = vec![mk("pass-pass", "PASS"), mk("pass-fail", "FAIL"),
                    mk("pass-unknown", "UNKNOWN"), mk("pass-na", "NOT_APPLICABLE"),
                    mk("na-na", "NOT_APPLICABLE"), mk("fail-pass", "PASS"),
                    mk("na-pass", "PASS")];
    let rows = compare_snapshots(&pre, &post);
    let t = |n: &str| rows.iter().find(|r| r["check"] == n).unwrap()["transition"].as_str().unwrap().to_string();
    assert_eq!(t("pass-pass"), "PASS");
    assert_eq!(t("pass-fail"), "FAIL");
    assert_eq!(t("pass-unknown"), "UNKNOWN");
    assert_eq!(t("pass-na"), "FAIL"); // vanished service, never silent N/A
    assert_eq!(t("na-na"), "NOT_APPLICABLE");
    assert_eq!(t("fail-pass"), "PASS");
    assert_eq!(t("na-pass"), "PASS");
    // Rows carry Pre | Expected | Post cells.
    let row = &rows[0];
    assert_eq!(row["pre"]["verdict"], "PASS");
    assert_eq!(row["post"]["verdict"], "PASS");
    assert!(row["expected"].is_object());
    // Blocking FAIL dominates overall; all-N/A = UNKNOWN (E4-C1).
    assert_eq!(compare_overall(&rows), "FAIL");
    let na_rows = compare_snapshots(&[mk("a", "NOT_APPLICABLE")], &[mk("a", "NOT_APPLICABLE")]);
    assert_eq!(compare_overall(&na_rows), "UNKNOWN");
    let pass_rows = compare_snapshots(&[mk("a", "PASS")], &[mk("a", "PASS")]);
    assert_eq!(compare_overall(&pass_rows), "PASS");
}
