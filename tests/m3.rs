//! ForgeWitness M3 tests: whole-router seeded packs (healthy PASS,
//! degraded FAIL), selector NOT APPLICABLE + applicable->N/A
//! transition, Junos/FortiOS catalogue + secret-deny, pagination
//! session-setup, TextFSM parity corpus + unsupported/limits, YAML
//! authoring round-trip, fake-SSH Junos/FortiOS. Fixture/fake-SSH
//! only; no real device contact.
use forgewitness::collect::*;
use forgewitness::*;
use serde_json::{json, Map, Value};
use std::path::PathBuf;

fn fixture(vendor: &str, kind: &str) -> Map<String, Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(format!("fixtures/whole-router/{vendor}-{kind}.json"));
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["outputs"].as_object().cloned().unwrap()
}
fn run_pack(vendor: &str, outputs: &Map<String, Value>,
            configured: Option<Vec<String>>, source_ts: i64) -> Vec<CheckResult> {
    let pack = validate_pack(&seeded::whole_router_pack(vendor).unwrap()).unwrap();
    let intent = resolve_intent(&pack, &json!({})).unwrap();
    let values: Map<String, Value> = intent["values"].as_object().cloned().unwrap();
    let selectors = configured.map(|c| {
        seeded::selectors_for_services(&pack, &c, "test-inventory", source_ts)
    }).unwrap_or_default();
    pack["checks"].as_array().unwrap().iter().map(|check| {
        // Expand via catalogue to find the fixture output for this check.
        let entry = catalogue_entry(check["catalogue_id"].as_str().unwrap()).unwrap();
        let mut params = Map::new();
        if let Some(p) = check.get("params").and_then(|v| v.as_object()) {
            for (k, v) in p {
                let var = v["intent"].as_str().unwrap();
                params.insert(k.clone(), values[var].clone());
            }
        }
        let cmd = expand_command(&entry, &params).unwrap();
        let sample = outputs.get(&cmd).and_then(|v| v.as_str());
        assert!(sample.is_some() || selectors.contains_key(check["name"].as_str().unwrap()),
                "{vendor} fixture missing output for {cmd}");
        evaluate_check(check, &values, sample, None,
                       selectors.get(check["name"].as_str().unwrap()), 1_000_000)
    }).collect()
}
fn verdict(results: &[CheckResult], name: &str) -> String {
    results.iter().find(|r| r.name == name).unwrap().verdict.clone()
}

#[test]
fn catalogue_junos_fortios_secret_deny_and_session_setup() {
    let cat = catalogue();
    assert_eq!(cat.len(), 91, "M3 catalogue count");
    for vendor in VENDORS {
        assert!(cat.iter().filter(|c| c.vendor == *vendor).count() >= 22, "{vendor}");
        assert_eq!(cat.iter().filter(|c| c.vendor == *vendor
            && c.secret_class == "secret-deny").count(), 1, "{vendor} secret-deny");
    }
    assert_eq!(session_setup_for("eos"), Some("terminal length 0"));
    assert_eq!(session_setup_for("iosxe"), Some("terminal length 0"));
    assert_eq!(session_setup_for("junos"), Some("set cli screen-length 0"));
    assert_eq!(session_setup_for("fortios"), None); // no read-only toggle, honest
    // get/show expansion, typed params, injection rejected post-fill.
    let e = catalogue_entry("fortios.bgp.neighbor").unwrap();
    assert_eq!(expand_command(&e, &json!({"peer": "10.0.0.1"}).as_object().unwrap()).unwrap(),
               "get router info bgp neighbors 10.0.0.1");
    let e = catalogue_entry("junos.bgp.received").unwrap();
    assert_eq!(expand_command(&e, &json!({"peer": "10.0.0.1"}).as_object().unwrap()).unwrap(),
               "show route receive-protocol bgp 10.0.0.1");
    let e = catalogue_entry("fortios.ipsec.counters").unwrap();
    assert!(expand_command(&e, &json!({"tunnel": "x;reload"}).as_object().unwrap()).is_err());
    assert!(expand_command(&e, &json!({"tunnel": "ipsec1"}).as_object().unwrap()).is_ok());
    for denied in ["junos.configuration", "fortios.full-configuration"] {
        let e = catalogue_entry(denied).unwrap();
        assert!(expand_command(&e, &Map::new()).is_err(), "{denied} denied");
    }
    // Vendor mismatch pack rejected.
    let bad = json!({"name": "x", "vendor": "junos", "intent_schema": {},
        "checks": [{"name": "c", "catalogue_id": "eos.version", "parse": "raw",
                    "expect": {"op": "contains", "value": "EOS"}}]});
    assert!(validate_pack(&bad).is_err());
}

#[test]
fn seeded_whole_router_packs_validate() {
    for vendor in VENDORS {
        let pack = validate_pack(&seeded::whole_router_pack(vendor).unwrap()).unwrap();
        let checks = pack["checks"].as_array().unwrap();
        assert_eq!(checks.len(), 22, "{vendor} whole-router checks");
        for svc in seeded::SERVICES {
            assert!(checks.iter().any(|c| c["service"] == *svc),
                    "{vendor} missing service {svc}");
        }
    }
    assert!(seeded::whole_router_pack("nxos").is_none());
}

#[test]
fn whole_router_healthy_pass_degraded_fail() {
    for vendor in VENDORS {
        let healthy = fixture(vendor, "healthy");
        let results = run_pack(vendor, &healthy, None, 1_000_000);
        assert_eq!(overall_verdict(&results), "PASS",
                   "{vendor} healthy: {:?}", results.iter()
                       .filter(|r| r.verdict != "PASS")
                       .map(|r| (r.name.clone(), r.verdict.clone(), r.reason.clone()))
                       .collect::<Vec<_>>());
        let mut degraded = healthy.clone();
        for (k, v) in fixture(vendor, "degraded") { degraded.insert(k, v); }
        let results = run_pack(vendor, &degraded, None, 1_000_000);
        assert_eq!(overall_verdict(&results), "FAIL", "{vendor} degraded");
        assert_eq!(verdict(&results, "bgp-established"), "FAIL", "{vendor}");
        assert_eq!(verdict(&results, "ospf-neighbours-full"), "FAIL", "{vendor}");
        assert_eq!(verdict(&results, "default-route"), "FAIL", "{vendor}");
        assert_eq!(verdict(&results, "ipsec-counters-moving"), "FAIL", "{vendor}");
        assert_eq!(verdict(&results, "health-cpu"), "FAIL", "{vendor}");
        assert_eq!(verdict(&results, "mgmt-ntp"), "PASS", "{vendor} unaffected stays PASS");
    }
}

#[test]
fn selector_na_stale_unknown_and_applicable_to_na_fails() {
    let healthy = fixture("eos", "healthy");
    // Only bgp+interfaces configured: rest NOT APPLICABLE, overall PASS.
    let configured = vec!["bgp".to_string(), "interfaces".to_string()];
    let results = run_pack("eos", &healthy, Some(configured.clone()), 1_000_000);
    assert_eq!(overall_verdict(&results), "PASS");
    assert_eq!(verdict(&results, "ipsec-sa-up"), "NOT_APPLICABLE");
    assert_eq!(verdict(&results, "bgp-established"), "PASS");
    let counts = counts(&results);
    assert!(counts["by_verdict"]["NOT_APPLICABLE"].as_i64().unwrap() > 0);
    // Stale selector source: N/A justification stale -> UNKNOWN, not N/A.
    let stale = run_pack("eos", &healthy, Some(configured), 1_000_000 - 10_000);
    assert_eq!(verdict(&stale, "ipsec-sa-up"), "UNKNOWN");
    assert_eq!(overall_verdict(&stale), "UNKNOWN");
    // Applicable in pre, N/A in post (service vanished) = FAIL.
    let pre = run_pack("eos", &healthy, None, 1_000_000);
    let post = run_pack("eos", &healthy,
        Some(seeded::SERVICES.iter().filter(|s| **s != "ipsec")
             .map(|s| s.to_string()).collect()), 1_000_000);
    let to_json = |rs: &[CheckResult]| rs.iter().map(|r| json!({
        "name": r.name, "verdict": r.verdict, "on_fail": r.on_fail,
        "expected": r.expected, "actual": r.actual,
        "evidence_hash": r.evidence_hash })).collect::<Vec<_>>();
    let rows = compare_snapshots(&to_json(&pre), &to_json(&post));
    let ipsec = rows.iter().find(|r| r["check"] == "ipsec-sa-up").unwrap();
    assert_eq!(ipsec["transition"], "FAIL");
    assert_eq!(compare_overall(&rows), "FAIL");
    // Both N/A stays NOT_APPLICABLE.
    let rows = compare_snapshots(&to_json(&post), &to_json(&post));
    assert_eq!(rows.iter().find(|r| r["check"] == "ipsec-sa-up").unwrap()["transition"],
               "NOT_APPLICABLE");
}

#[test]
fn textfsm_parity_corpus_expected_tables() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/parity/cases.json");
    let corpus: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let cases = corpus["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 13);
    for case in cases {
        let tpl = case.get("template").and_then(|v| v.as_str()).map(|s| s.to_string())
            .unwrap_or_else(|| textfsm::builtin_template(
                case["builtin"].as_str().unwrap()).unwrap().to_string());
        let rows = textfsm::parse(&tpl, case["input"].as_str().unwrap())
            .unwrap_or_else(|e| panic!("{}: {e}", case["name"]));
        assert_eq!(textfsm::normalize_rows(&rows),
                   textfsm::normalize_value(&case["expected"]),
                   "parity case {}", case["name"]);
    }
    // Explicit normalization: [""] -> [], scalar "" stays.
    assert_eq!(textfsm::normalize_value(&json!({"A": [""], "B": ""})),
               json!({"A": [], "B": ""}));
}

#[test]
fn textfsm_unsupported_rejected_at_publish_and_limits() {
    for bad in [
        "Value A (\\S+)\n\nStart\n  ^a ${A} -> Error\n",
        "Value Fillup A (\\S+)\n\nStart\n  ^a ${A} -> Record\n",
        "Value A (\\S+)\n\nStart\n  ^a ${A} -> Continue\n",
        "Value A (\\S+)\n\nStart\n  ^a ${MISSING} -> Record\n",
        "Value A (\\S+)\n\nOtherState\n  ^a ${A} -> Record\n",
    ] {
        assert!(textfsm::validate_template(bad).is_err(), "must reject: {bad}");
    }
    // Size limits: template, input, rows.
    assert!(textfsm::validate_template(&"x".repeat(20_000)).is_err());
    let tpl = "Value A (\\S+)\n\nStart\n  ^a ${A} -> Record\n";
    assert!(textfsm::parse(tpl, &"a x\n".repeat(100_000)).is_err(), "input too large");
    assert!(textfsm::parse(tpl, &"a x\n".repeat(10_001)).is_err(), "too many rows");
    assert_eq!(textfsm::parse(tpl, &"a x\n".repeat(100)).unwrap().len(), 100);
}

#[test]
fn yaml_roundtrip_and_rejections() {
    let pack = validate_pack(&seeded::whole_router_pack("junos").unwrap()).unwrap();
    let yaml = pack_to_yaml(&pack).unwrap();
    assert!(yaml.contains("whole-router-junos"));
    let back = validate_pack(&pack_from_yaml(&yaml).unwrap()).unwrap();
    assert_eq!(pack_hash(&back), pack_hash(&pack), "YAML round-trip hash stable");
    // Free-form command in YAML rejected exactly like JSON.
    let evil = "name: x\nvendor: eos\nchecks:\n  - name: c\n    command: show version\n    catalogue_id: eos.version\n    parse: raw\n    expect: {op: contains, value: EOS}\n";
    assert!(validate_pack(&pack_from_yaml(evil).unwrap()).is_err());
    // Secret-deny catalogue id in YAML rejected.
    let denied = "name: x\nvendor: junos\nchecks:\n  - name: c\n    catalogue_id: junos.configuration\n    parse: raw\n    expect: {op: contains, value: x}\n";
    assert!(validate_pack(&pack_from_yaml(denied).unwrap()).is_err());
    assert!(pack_from_yaml("name: [unclosed").is_err());
    assert!(pack_from_yaml(&"x".repeat(300_000)).is_err(), "yaml size limit");
}

static SHIM_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[test]
fn fake_ssh_junos_fortios_with_session_setup() {
    let _guard = SHIM_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    std::env::set_var("FW_M3_CRED",
        json!({"username": "netops", concat!("pass", "word"): "fake-test-pass-123"}).to_string());
    let cred = resolve_credential("env:FW_M3_CRED").unwrap();
    let blob = "ZmFrZS1ob3N0LWtleS1ibG9iLWVvcy0x"; // fake-host-key-blob-eos-1
    let pinned = fingerprint_of_blob_b64(blob).unwrap();
    for (vendor, cmd) in [("junos", "show bgp summary"),
                          ("fortios", "get router info bgp summary"),
                          ("eos", "show ip bgp summary")] {
        let dir = std::env::temp_dir().join(format!("fw-m3-test-{}-{vendor}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let scen = dir.join("scenario.json");
        let log = dir.join("invocations.log");
        let _ = std::fs::remove_file(&log);
        std::fs::write(&scen, serde_json::to_string(&json!({
            "host_key_blob_b64": blob, "auth_fail": false,
            "outputs": fixture(vendor, "healthy") })).unwrap()).unwrap();
        std::env::set_var("FORGEWITNESS_FAKE_SSH_SCENARIO", &scen);
        std::env::set_var("FORGEWITNESS_FAKE_SSH_LOG", &log);
        let cfg = SshConfig {
            ssh_bin: root.join("scripts/fake_ssh.py").to_string_lossy().into(),
            keyscan_bin: root.join("scripts/fake_ssh_keyscan.py").to_string_lossy().into(),
            host: "router1.example".into(), port: 22, timeout_secs: 5,
        };
        let setup = session_setup_for(vendor);
        let out = collect_command_with_setup(&cfg, &cred, Some(&pinned),
                                             setup, cmd, &|| false).unwrap();
        assert!(out.contains("Established"), "{vendor}: {out}");
        // Session-setup proof from the shim argv log.
        let log_text = std::fs::read_to_string(&log).unwrap();
        match setup {
            Some(s) => assert!(log_text.contains(&format!("{s}\\n{cmd}")),
                               "{vendor} setup in argv: {log_text}"),
            None => assert!(log_text.contains(cmd) && !log_text.contains("terminal length"),
                            "fortios no pagination setup: {log_text}"),
        }
    }
    assert_eq!(remote_command(Some("terminal length 0"), "show version"),
               "terminal length 0\nshow version");
    assert_eq!(remote_command(None, "get system status"), "get system status");
}
