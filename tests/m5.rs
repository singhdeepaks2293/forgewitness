//! M5: schedules (min interval/rate/jitter/maintenance), ForgeProbe
//! external verdicts, soak delta, retention. Mock/fixture only.
use forgewitness::m5::*;
use forgewitness::*;
use serde_json::json;
use std::collections::BTreeMap;

fn sched_body(interval: i64) -> serde_json::Value {
    json!({"name": "deep", "pack_id": "p1", "device_id": "d1",
           "interval_secs": interval, "enabled": true})
}
#[test]
fn schedule_min_interval_and_rate_budget_reject_too_frequent() {
    // Below minimum interval (300s default) rejected, not clamped.
    assert!(validate_schedule(&sched_body(60), 300, 12, 0.0).is_err());
    assert!(validate_schedule(&sched_body(299), 300, 12, 0.0).is_err());
    assert!(validate_schedule(&sched_body(300), 300, 12, 0.0).is_ok());
    // Rate budget: 300s = 12/hour exactly fits; tighter budget rejects.
    assert!(validate_schedule(&sched_body(300), 60, 6, 0.0).is_err());
    // Summed device rate: existing 10/hour + 12/hour > 12 budget.
    assert!(validate_schedule(&sched_body(300), 300, 12, 10.0).is_err());
    // Disabled schedule does not consume budget.
    let mut b = sched_body(300);
    b["enabled"] = json!(false);
    assert!(validate_schedule(&b, 300, 12, 10.0).is_ok());
    // Jitter bounds.
    let mut b = sched_body(600);
    b["jitter_secs"] = json!(301);
    assert!(validate_schedule(&b, 300, 12, 0.0).is_err());
    b["jitter_secs"] = json!(60);
    assert!(validate_schedule(&b, 300, 12, 0.0).is_ok());
}
#[test]
fn jitter_deterministic_bounded_and_maintenance_suppression() {
    for slot in [0, 1000, 999999] {
        let o = jitter_offset("sched-abc", slot, 60);
        assert!((0..=60).contains(&o));
        assert_eq!(o, jitter_offset("sched-abc", slot, 60));
    }
    assert_eq!(jitter_offset("s", 1, 0), 0);
    assert!(next_run_after("s", 1000, 600, 60) >= 1600);
    let windows = json!([{"start": 100, "end": 200, "reason": "upgrade"}]);
    assert!(in_maintenance(&windows, 150).is_some());
    assert!(in_maintenance(&windows, 200).is_none());
    assert!(in_maintenance(&windows, 99).is_none());
    // Bad window rejected at validation.
    let mut b = sched_body(600);
    b["maintenance_windows"] = json!([{"start": 200, "end": 100}]);
    assert!(validate_schedule(&b, 300, 12, 0.0).is_err());
}
#[test]
fn scheduled_actor_can_do_nothing_via_api() {
    for action in ["read", "pack_write", "run_create", "raw_evidence",
                   "gate_ack", "device_write", "enroll", "collection_create", "admin"] {
        assert!(!scheduled_actor_allowed(action), "{action}");
    }
    assert_eq!(scheduled_actor("sched-1"), "scheduled:sched-1");
}
fn probe_items(now: i64) -> Vec<serde_json::Value> {
    vec![
        json!({"id": "c1", "name": "leaf ping", "kind": "icmp", "target": "10.0.0.5",
               "interval_s": 60, "last_run": now - 10, "last_status": "OK",
               "last_message": "icmp ok", "last_value": 1.0}),
        json!({"id": "c2", "name": "leaf dns", "kind": "dns", "target": "leaf.example",
               "interval_s": 60, "last_run": now - 10, "last_status": "PROBLEM",
               "last_message": "no A record", "last_value": 0.0}),
        json!({"id": "c3", "name": "leaf http", "kind": "http", "target": "http://10.0.0.5/",
               "interval_s": 60, "last_run": now - 10, "last_status": "UNKNOWN",
               "last_message": "", "last_value": null}),
        json!({"id": "c4", "name": "leaf ssh port", "kind": "tcp", "target": "10.0.0.5:22",
               "interval_s": 60, "last_run": now - 5000, "last_status": "OK",
               "last_message": "open", "last_value": 1.0}),
    ]
}
#[test]
fn forgeprobe_verdict_mapping_pass_fail_unknown_stale() {
    let now = 1_700_000_000;
    let items = probe_items(now);
    let spec = |kind: &str, target: &str| json!({"probe_kind": kind, "target": target});
    let (v, _, a) = probe_verdict(match_probe_check(&items, &spec("ping", "10.0.0.5")), now);
    assert_eq!(v, "PASS");
    assert_eq!(a["probe_kind"], "icmp");
    let (v, _, _) = probe_verdict(match_probe_check(&items, &spec("dns", "leaf.example")), now);
    assert_eq!(v, "FAIL");
    let (v, _, _) = probe_verdict(match_probe_check(&items, &spec("http", "http://10.0.0.5/")), now);
    assert_eq!(v, "UNKNOWN");
    // Stale OK is UNKNOWN, never PASS.
    let (v, r, _) = probe_verdict(match_probe_check(&items, &spec("port", "10.0.0.5:22")), now);
    assert_eq!(v, "UNKNOWN");
    assert!(r.contains("stale"));
    // Missing check = UNKNOWN. Match by id and by name.
    let (v, _, _) = probe_verdict(match_probe_check(&items, &spec("icmp", "10.9.9.9")), now);
    assert_eq!(v, "UNKNOWN");
    assert!(match_probe_check(&items, &json!({"probe_kind": "icmp", "check_id": "c1"})).is_some());
    assert!(match_probe_check(&items, &json!({"probe_kind": "dns", "probe_name": "leaf dns"})).is_some());
    // Config: env-ref only, no plaintext, https loud.
    assert!(validate_forgeprobe_config("http://127.0.0.1:8420", "env:FP_TOKEN").is_ok());
    assert!(validate_forgeprobe_config("http://127.0.0.1:8420", "plaintext").is_err());
    assert!(validate_forgeprobe_config("https://127.0.0.1:8420", "").is_err());
}
#[test]
fn external_check_in_pack_evaluates() {
    let pack = json!({"name": "ext", "vendor": "eos", "intent_schema": {},
        "checks": [
            {"name": "ping-leaf", "stage": "both", "kind": "external",
             "external": {"probe_kind": "ping", "target": "10.0.0.5"},
             "expect": {"op": "external_ok"}, "on_fail": "block", "volatility": "state"},
            {"name": "version", "stage": "both", "catalogue_id": "eos.version",
             "parse": "raw", "expect": {"op": "contains", "value": "4.32"},
             "on_fail": "block", "volatility": "version"}]});
    let normalized = validate_pack(&pack).expect("external pack valid");
    let values = serde_json::Map::new();
    let check = &normalized["checks"][0];
    let ok = external_sample("PASS", "ok", &json!({"source": "forgeprobe", "last_status": "OK"}));
    let r = evaluate_check(check, &values, Some(&ok), None, None, 1000);
    assert_eq!(r.verdict, "PASS");
    assert_eq!(r.kind, "external");
    assert_eq!(r.catalogue_id, "external:forgeprobe:icmp");
    let bad = external_sample("FAIL", "problem", &json!({"source": "forgeprobe"}));
    assert_eq!(evaluate_check(check, &values, Some(&bad), None, None, 1000).verdict, "FAIL");
    // Down / no sample = UNKNOWN.
    assert_eq!(evaluate_check(check, &values, None, None, None, 1000).verdict, "UNKNOWN");
    // Bad external specs rejected at publish.
    let mut bad_pack = pack.clone();
    bad_pack["checks"][0]["external"]["probe_kind"] = json!("snmp");
    assert!(validate_pack(&bad_pack).is_err());
    let mut bad_pack = pack.clone();
    bad_pack["checks"][0]["external"] = json!({"probe_kind": "icmp"});
    assert!(validate_pack(&bad_pack).is_err());
}
fn results(rows: &[(&str, &str, serde_json::Value)]) -> Vec<serde_json::Value> {
    rows.iter().map(|(n, v, a)| json!({"name": n, "verdict": v, "actual": a})).collect()
}
#[test]
fn soak_delta_flap_error_crash_unknown_pass() {
    let vol: BTreeMap<String, String> = [("bgp".into(), "state".into()),
        ("if-errors".into(), "monotonic_counter".into()),
        ("version".into(), "version".into())].into_iter().collect();
    let base = results(&[("bgp", "PASS", json!({"rows": 1})),
                         ("if-errors", "PASS", json!(5)),
                         ("version", "PASS", json!(true))]);
    let empty = BTreeMap::new();
    // Clean re-run PASS.
    let (v, d) = soak_delta(&base, &base, &vol, &empty, &empty);
    assert_eq!(v, "PASS");
    assert!(d.is_empty());
    // Flap PASS->FAIL.
    let rerun = results(&[("bgp", "FAIL", json!({"rows": 0})),
                          ("if-errors", "PASS", json!(5)),
                          ("version", "PASS", json!(true))]);
    let (v, d) = soak_delta(&base, &rerun, &vol, &empty, &empty);
    assert_eq!(v, "FAIL");
    assert_eq!(d[0]["delta"], "flap");
    // Actual changed on state check while still PASS = flap.
    let rerun = results(&[("bgp", "PASS", json!({"rows": 2})),
                          ("if-errors", "PASS", json!(5)),
                          ("version", "PASS", json!(true))]);
    assert_eq!(soak_delta(&base, &rerun, &vol, &empty, &empty).0, "FAIL");
    // Error counter increase.
    let rerun = results(&[("bgp", "PASS", json!({"rows": 1})),
                          ("if-errors", "PASS", json!(9)),
                          ("version", "PASS", json!(true))]);
    let (v, d) = soak_delta(&base, &rerun, &vol, &empty, &empty);
    assert_eq!(v, "FAIL");
    assert_eq!(d[0]["delta"], "error_counter_increase");
    // New crash marker in sample.
    let mut samples = BTreeMap::new();
    samples.insert("version".to_string(), "EOS 4.32 crash core dump".to_string());
    let (v, d) = soak_delta(&base, &base, &vol, &empty, &samples);
    assert_eq!(v, "FAIL");
    assert_eq!(d[0]["delta"], "crash_marker_new");
    // UNKNOWN re-run blocks verified.
    let rerun = results(&[("bgp", "UNKNOWN", json!(null)),
                          ("if-errors", "PASS", json!(5)),
                          ("version", "PASS", json!(true))]);
    assert_eq!(soak_delta(&base, &rerun, &vol, &empty, &empty).0, "UNKNOWN");
    // Zero applicable = UNKNOWN.
    assert_eq!(soak_delta(&base, &[], &vol, &empty, &empty).0, "UNKNOWN");
    // Soak config validation + planned reruns.
    let cfg = validate_soak(&json!({"duration_secs": 1800, "interval_secs": 300})).unwrap();
    assert_eq!(cfg["planned_reruns"], 6);
    assert!(validate_soak(&json!({"duration_secs": 0})).is_err());
    assert!(validate_soak(&json!({"duration_secs": 2, "interval_secs": 1})).is_ok());
}
#[test]
fn retention_cutoffs_and_version() {
    let (raw, parsed, verdicts) = retention_cutoffs(1_700_000_000, 30.0, 90.0, 365.0);
    assert_eq!(1_700_000_000 - raw, 30 * 86400);
    assert_eq!(1_700_000_000 - parsed, 90 * 86400);
    assert_eq!(1_700_000_000 - verdicts, 365 * 86400);
    assert_eq!(VERSION, "0.5.0");
    let spec = openapi();
    for path in ["/api/schedules", "/api/scheduler/tick", "/api/forgeprobe/config",
                 "/api/check-runs/{id}/soak", "/api/admin/purge", "/api/admin/backup"] {
        assert!(spec["paths"].get(path).is_some(), "{path}");
    }
}
