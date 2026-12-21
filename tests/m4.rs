//! M4 ForgeCTM adapter contract tests (mock/fixture labelled):
//! E1 gate decisions, adapter actor scoping matrix, deterministic
//! idempotency, evidence-by-reference, approval pin pack_version.
//! forgecheck/1 is unchanged except additive fields.
use forgewitness::*;
use serde_json::json;

#[test]
fn gate_decision_e1_matrix() {
    for action in ["submit", "complete"] {
        assert_eq!(gate_decision("PASS", action, false)["allowed"], json!(true));
        let pww = gate_decision("PASS_WITH_WARNINGS", action, false);
        assert_eq!(pww["allowed"], json!(false));
        assert_eq!(pww["requires_ack"], json!(true));
        assert_eq!(
            gate_decision("PASS_WITH_WARNINGS", action, true)["allowed"],
            json!(true)
        );
        for overall in ["FAIL", "UNKNOWN", "NOT_APPLICABLE", "garbage"] {
            assert_eq!(
                gate_decision(overall, action, true)["allowed"],
                json!(false),
                "{overall} must never open the {action} gate, ack or not"
            );
        }
    }
    // Rollback is offered on complete failure, never auto-triggered.
    let d = gate_decision("FAIL", "complete", false);
    assert_eq!(d["rollback_offered"], json!(true));
    assert_eq!(d["auto_rollback"], json!(false));
    assert_eq!(d["auto_ticket"], json!(false));
    assert_eq!(gate_decision("FAIL", "submit", false)["rollback_offered"], json!(false));
    assert_eq!(d["contract"], json!("forgecheck/1"));
}

#[test]
fn adapter_actor_scoping_matrix() {
    for allowed in ["read", "run_create", "collection_create", "gate_evaluate", "evidence_refs"] {
        assert!(adapter_actor_allowed(allowed), "{allowed}");
    }
    for denied in ["pack_write", "raw_evidence", "enroll", "device_write", "gate_ack", "admin"] {
        assert!(!adapter_actor_allowed(denied), "{denied} must be denied to adapter");
    }
}

#[test]
fn adapter_idempotency_key_deterministic_and_stage_scoped() {
    let a = adapter_idempotency_key("push_plan:7", "pre", "leaf-01", "hash1", "intent1");
    let b = adapter_idempotency_key("push_plan:7", "pre", "leaf-01", "hash1", "intent1");
    assert_eq!(a, b, "retry of same pinned submission replays, no duplicate device hit");
    assert_ne!(a, adapter_idempotency_key("push_plan:7", "post", "leaf-01", "hash1", "intent1"));
    assert_ne!(a, adapter_idempotency_key("push_plan:7", "pre", "leaf-02", "hash1", "intent1"));
    assert_ne!(a, adapter_idempotency_key("push_plan:7", "pre", "leaf-01", "hash2", "intent1"));
    assert_ne!(a, adapter_idempotency_key("push_plan:8", "pre", "leaf-01", "hash1", "intent1"));
}

#[test]
fn evidence_ref_is_reference_only() {
    let r = evidence_ref("run-abc");
    assert_eq!(r["evidence_url"], json!("/api/check-runs/run-abc/evidence"));
    assert_eq!(r["raw_evidence_included"], json!(false));
    let s = r.to_string();
    assert!(!s.contains("Bearer") && !s.contains("token") && !s.contains("password"));
}

#[test]
fn approval_pin_carries_pack_version_additively() {
    let intent = json!({"values": {"peer": "10.0.0.1"}});
    let pin = approval_pin_versioned("pack-1", Some(3), "abc", &intent, Some("run-pre"), "leaf-01", Some("push_plan:7"));
    assert_eq!(pin["contract"], json!("forgecheck/1"));
    assert_eq!(pin["pack_version"], json!(3));
    assert_eq!(pin["pre_run_id"], json!("run-pre"));
    assert_eq!(pin["pre_run_ttl_secs"], json!(PRE_RUN_TTL_SECS));
    assert_eq!(pin["intent_hash"].as_str().unwrap().len(), 64);
    // Legacy pin shape still readable (pack_version null).
    let old = approval_pin("pack-1", "abc", &intent, None, "leaf-01", None);
    assert_eq!(old["pack_version"], json!(null));
    assert_eq!(VERSION, "0.5.0");
    assert_eq!(CONTRACT, "forgecheck/1");
}
