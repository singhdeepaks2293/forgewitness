use forgewitness::*;
use serde_json::{json, Map};

fn pack() -> serde_json::Value {
    validate_pack(&json!({
        "name":"router-health","vendor":"eos",
        "intent_schema":{"peer":{"type":"ip"},"min_prefixes":{"type":"int","default":10}},
        "checks":[
            {"name":"bgp-established","stage":"both","catalogue_id":"eos.bgp.summary","parse":"textfsm",
             "expect":{"op":"field_eq","field":"STATE","value":"Established"},"on_fail":"block","volatility":"state"},
            {"name":"bgp-prefixes","stage":"post","catalogue_id":"eos.bgp.summary","parse":"textfsm",
             "expect":{"op":"field_gte","field":"PREFIXES","value":{"intent":"min_prefixes"}},"on_fail":"warn","volatility":"monotonic_counter"},
            {"name":"version-raw","stage":"both","catalogue_id":"eos.version","parse":"raw",
             "expect":{"op":"contains","value":"4.32"},"on_fail":"block","volatility":"version"}
        ]})).unwrap()
}
const BGP: &str = "Neighbor V AS MsgRcvd MsgSent TblVer InQ OutQ Up/Down State/PfxRcd\n10.0.0.1 4 65001 100 100 5 0 0 01:00:00 Established 1240\n";
#[test]
fn catalogue_expansion_and_injection_rejected() {
    let e = catalogue_entry("eos.bgp.neighbor").unwrap();
    let mut p = Map::new(); p.insert("peer".into(), json!("10.0.0.1"));
    assert_eq!(expand_command(&e, &p).unwrap(), "show ip bgp neighbors 10.0.0.1");
    for bad in ["10.0.0.1;reload", "10.0.0.1|tee x", "10.0.0.1\nconfigure", "$(reboot)", "conf t"] {
        let mut p = Map::new(); p.insert("peer".into(), json!(bad));
        assert!(expand_command(&e, &p).is_err(), "must reject {bad}");
    }
    let iface = catalogue_entry("eos.interface.status").unwrap();
    for bad in ["Ethernet1/1;shutdown", "Ethernet1/1|append flash:x", "run bash"] {
        let mut p = Map::new(); p.insert("interface".into(), json!(bad));
        assert!(expand_command(&iface, &p).is_err(), "must reject {bad}");
    }
    // secret-deny command refused
    assert!(expand_command(&catalogue_entry("eos.running-config").unwrap(), &Map::new()).is_err());
}
#[test]
fn free_form_command_banned_in_pack() {
    let bad = json!({"name":"x","checks":[{"name":"c","catalogue_id":"eos.version","command":"show version; reload","expect":{"op":"contains","value":"x"}}]});
    assert!(validate_pack(&bad).is_err());
}
#[test]
fn pack_hash_stable_and_intent_defaults_visible() {
    let p = pack();
    assert_eq!(pack_hash(&p), pack_hash(&pack()));
    let intent = resolve_intent(&p, &json!({"peer":"10.0.0.1"})).unwrap();
    assert_eq!(intent["defaults_used"], json!(["min_prefixes"]));
    assert!(resolve_intent(&p, &json!({"peer":"10.0.0.1;reload"})).is_err());
}
#[test]
fn textfsm_parity_fixture_and_normalization() {
    let tpl = textfsm::builtin_template("eos_bgp_summary").unwrap();
    let rows = textfsm::parse(tpl, BGP).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["PEER"], json!("10.0.0.1"));
    assert_eq!(rows[0]["STATE"], json!("Established"));
    assert_eq!(rows[0]["PREFIXES"], json!("1240"));
    // List normalization: [] not [""]
    let tpl2 = "Value List ITEM (\\S+)\nValue NAME (\\S+)\n\nStart\n  ^${NAME} -> Record\n";
    let rows = textfsm::parse(tpl2, "router1\n").unwrap();
    assert_eq!(rows[0]["ITEM"], json!([]));
    // unsupported rejected at publish
    assert!(textfsm::validate_template("Value X (\\S+)\n\nStart\n  ^${X} -> Error\n").is_err());
    assert!(textfsm::parse(tpl, &"x".repeat(300_000)).is_err());
}
#[test]
fn engine_raw_textfsm_and_unknown() {
    let p = pack();
    let intent = resolve_intent(&p, &json!({"peer":"10.0.0.1"})).unwrap();
    let values = intent["values"].as_object().unwrap().clone();
    let checks = p["checks"].as_array().unwrap();
    let r = evaluate_check(&checks[0], &values, Some(BGP), None, None, 1000);
    assert_eq!(r.verdict, "PASS");
    let r = evaluate_check(&checks[2], &values, Some("EOS 4.32.1"), None, None, 1000);
    assert_eq!(r.verdict, "PASS");
    let r = evaluate_check(&checks[0], &values, None, None, None, 1000);
    assert_eq!(r.verdict, "UNKNOWN");
    let r = evaluate_check(&checks[0], &values, Some("garbage"), None, None, 1000);
    assert_eq!(r.verdict, "FAIL"); // zero rows, field_eq fails, not PASS
}
#[test]
fn verdict_algebra_edges() {
    let mk = |v: &str, f: &str| CheckResult { name: "c".into(), kind: "catalogue".into(), verdict: v.into(), on_fail: f.into(),
        command: None, catalogue_id: "eos.version".into(), expected: json!(null), actual: json!(null),
        evidence_hash: "".into(), redacted_sample: "".into(), parsed: None, reason: "".into() };
    assert_eq!(overall_verdict(&[]), "UNKNOWN"); // zero applicable
    assert_eq!(overall_verdict(&[mk("NOT_APPLICABLE", "block")]), "UNKNOWN");
    assert_eq!(overall_verdict(&[mk("PASS", "block"), mk("FAIL", "warn")]), "PASS_WITH_WARNINGS");
    assert_eq!(overall_verdict(&[mk("FAIL", "warn"), mk("UNKNOWN", "warn")]), "UNKNOWN");
    assert_eq!(overall_verdict(&[mk("UNKNOWN", "warn"), mk("FAIL", "block")]), "FAIL");
    assert!(gate_allows("PASS", false));
    assert!(!gate_allows("PASS_WITH_WARNINGS", false));
    assert!(gate_allows("PASS_WITH_WARNINGS", true));
    assert!(!gate_allows("UNKNOWN", true));
}
#[test]
fn stale_na_is_unknown_fresh_na_is_na() {
    let p = pack();
    let intent = resolve_intent(&p, &json!({"peer":"10.0.0.1"})).unwrap();
    let values = intent["values"].as_object().unwrap().clone();
    let check = &p["checks"][0];
    let fresh = json!({"applicable":false,"reason":"bgp not configured","source":"inventory","source_ts":990});
    assert_eq!(evaluate_check(check, &values, None, None, Some(&fresh), 1000).verdict, "NOT_APPLICABLE");
    let stale = json!({"applicable":false,"reason":"x","source":"inventory","source_ts":10});
    assert_eq!(evaluate_check(check, &values, None, None, Some(&stale), 1000).verdict, "UNKNOWN");
}
#[test]
fn compare_operators_and_counter_reset() {
    assert!(compare_op("same_as_pre", &json!(5), &json!(5), 0.0, None, None).unwrap());
    assert!(compare_op("gte_pre", &json!(5), &json!(6), 0.0, None, None).unwrap());
    assert!(compare_op("within_pct_pre", &json!(100), &json!(98), 5.0, None, None).unwrap());
    assert!(!compare_op("within_pct_pre", &json!(100), &json!(80), 5.0, None, None).unwrap());
    assert!(compare_op("traffic_counter_increasing", &json!(100), &json!(150), 0.0, None, None).unwrap());
    assert!(!compare_op("error_counter_not_increasing", &json!(10), &json!(50), 5.0, None, None).unwrap());
    // reboot reset: uptime drops, counter restarted and moving
    assert!(compare_op("traffic_counter_increasing", &json!(99999), &json!(500), 0.0, Some(86400.0), Some(600.0)).unwrap());
    assert!(compare_op("no_new_since_pre", &json!(["a","b"]), &json!(["a"]), 0.0, None, None).unwrap());
    assert!(!compare_op("no_new_since_pre", &json!(["a"]), &json!(["a","c"]), 0.0, None, None).unwrap());
}
#[test]
fn redaction_removes_secrets() {
    let s = "username admin password 7 0822455D0A16\nsnmp-server community S3cretCommunity RO\nkey-string hunter2value\nBGP Established";
    let r = redact(s);
    assert!(!r.contains("0822455D0A16") && !r.contains("S3cretCommunity") && !r.contains("hunter2value"));
    assert!(r.contains("Established") && r.contains("[REDACTED]"));
}
