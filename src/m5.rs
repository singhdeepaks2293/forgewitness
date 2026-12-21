//! ForgeWitness M5 pure logic: scheduled deep checks, ForgeProbe
//! external-test verdicts, upgrade soak delta, retention cutoffs.
//! Mock/fixture/fake-SSH proven only; no real device/ForgeProbe/
//! ForgeCTM claim beyond the local live two-sided smoke (fixture tier).
//!
//! Boundary (plan A9/D2): scheduled deep checks produce *records*,
//! never alerts. ForgeProbe owns monitoring/notification and may
//! consume these verdicts; ForgeWitness never pages, tickets,
//! applies, or auto-rollbacks.

use serde_json::{json, Value};

pub const SCHEDULED_ACTOR_PREFIX: &str = "scheduled:";
pub const DEFAULT_MIN_SCHEDULE_INTERVAL_SECS: i64 = 300;
pub const DEFAULT_RATE_BUDGET_PER_HOUR: i64 = 12;
pub const PROBE_KINDS: &[&str] = &["icmp", "dns", "http", "tcp"];

/// The scheduled actor is an internal identity, not a login role:
/// it may do nothing through the API (no enroll, no publish, no ack,
/// no raw evidence). It only runs already-approved pack+device
/// schedules created by an operator.
pub fn scheduled_actor_allowed(_action: &str) -> bool {
    false
}
pub fn scheduled_actor(schedule_id: &str) -> String {
    format!("{SCHEDULED_ACTOR_PREFIX}{schedule_id}")
}

/// Normalize probe kind aliases: ping->icmp, port->tcp (ForgeProbe
/// kinds are icmp/dns/http/tcp).
pub fn normalize_probe_kind(kind: &str) -> Option<&'static str> {
    match kind {
        "icmp" | "ping" => Some("icmp"),
        "dns" => Some("dns"),
        "http" => Some("http"),
        "tcp" | "port" => Some("tcp"),
        _ => None,
    }
}

/// Validate a schedule request. Minimum interval and the per-device
/// hourly rate budget are both enforced at create/update time:
/// too-frequent schedules are rejected, never silently clamped.
/// `existing_rate_per_hour` is the summed rate of other enabled
/// schedules for the same device.
pub fn validate_schedule(
    body: &Value,
    min_interval_secs: i64,
    rate_budget_per_hour: i64,
    existing_rate_per_hour: f64,
) -> Result<Value, String> {
    let name = body.get("name").and_then(|v| v.as_str()).unwrap_or("");
    if name.is_empty() || name.len() > 80 {
        return Err("schedule.name required (<=80 chars)".into());
    }
    let pack_id = body.get("pack_id").and_then(|v| v.as_str()).unwrap_or("");
    let device_id = body.get("device_id").and_then(|v| v.as_str()).unwrap_or("");
    if pack_id.is_empty() || device_id.is_empty() {
        return Err("schedule pack_id and device_id required".into());
    }
    let interval = body.get("interval_secs").and_then(|v| v.as_i64()).unwrap_or(0);
    if interval < min_interval_secs {
        return Err(format!(
            "interval_secs {interval} below minimum {min_interval_secs} (scheduled deep checks are periodic, not polling; ForgeProbe owns polling)"));
    }
    if interval > 7 * 86400 {
        return Err("interval_secs above maximum 604800 (7d)".into());
    }
    let rate = 3600.0 / interval as f64;
    if rate > rate_budget_per_hour as f64 {
        return Err(format!(
            "rate budget exceeded: interval {interval}s = {rate:.1} runs/hour > budget {rate_budget_per_hour}/hour/device"));
    }
    let enabled = body.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
    if enabled && existing_rate_per_hour + rate > rate_budget_per_hour as f64 {
        return Err(format!(
            "rate budget exceeded for device: existing {existing_rate_per_hour:.1}/hour + this {rate:.1}/hour > budget {rate_budget_per_hour}/hour"));
    }
    let jitter = body.get("jitter_secs").and_then(|v| v.as_i64())
        .unwrap_or_else(|| (interval / 10).min(300));
    if jitter < 0 || jitter > interval / 2 {
        return Err("jitter_secs must be 0..=interval_secs/2".into());
    }
    let maintenance = body.get("maintenance_windows").cloned().unwrap_or(json!([]));
    let windows = maintenance.as_array().ok_or("maintenance_windows must be array")?;
    for w in windows {
        let start = w.get("start").and_then(|v| v.as_i64());
        let end = w.get("end").and_then(|v| v.as_i64());
        match (start, end) {
            (Some(s), Some(e)) if e > s => {}
            _ => return Err("maintenance window needs start<end (epoch secs)".into()),
        }
    }
    Ok(json!({
        "name": name, "pack_id": pack_id, "device_id": device_id,
        "interval_secs": interval, "jitter_secs": jitter, "enabled": enabled,
        "maintenance_windows": maintenance,
        "intent": body.get("intent").cloned().unwrap_or(json!({})),
        "configured_services": body.get("configured_services").cloned().unwrap_or(json!([])),
        "rate_per_hour": rate,
        "min_interval_secs": min_interval_secs,
        "rate_budget_per_hour": rate_budget_per_hour,
    }))
}

/// Deterministic jitter offset in [0, jitter_secs] for a schedule
/// slot, so fleets do not thundering-herd and tests can reproduce.
pub fn jitter_offset(schedule_id: &str, slot: i64, jitter_secs: i64) -> i64 {
    if jitter_secs <= 0 {
        return 0;
    }
    let h = crate::sha256_hex(&format!("{schedule_id}|{slot}"));
    let n = i64::from_str_radix(&h[..8], 16).unwrap_or(0).abs();
    n % (jitter_secs + 1)
}
pub fn next_run_after(schedule_id: &str, due: i64, interval_secs: i64, jitter_secs: i64) -> i64 {
    due + interval_secs + jitter_offset(schedule_id, due, jitter_secs)
}
/// Maintenance suppression: inside a window the tick records
/// `suppressed` and does not run (shared with ForgeProbe semantics).
pub fn in_maintenance(windows: &Value, now: i64) -> Option<Value> {
    windows.as_array()?.iter()
        .find(|w| {
            let s = w.get("start").and_then(|v| v.as_i64()).unwrap_or(i64::MAX);
            let e = w.get("end").and_then(|v| v.as_i64()).unwrap_or(i64::MIN);
            now >= s && now < e
        })
        .cloned()
}

// ---------------- ForgeProbe external tests ----------------
/// Config: base URL (http; https client not built, loud) + token by
/// env reference only (`env:NAME`), never a plaintext token.
pub fn validate_forgeprobe_config(base_url: &str, token_ref: &str) -> Result<(), String> {
    if !base_url.is_empty() {
        if base_url.starts_with("https://") {
            return Err("forgeprobe base_url https not supported by built-in client (use loopback http or TLS proxy)".into());
        }
        let rest = base_url.strip_prefix("http://")
            .ok_or("forgeprobe base_url must be http://host:port")?;
        let hostport = rest.split('/').next().unwrap_or("");
        if hostport.is_empty() || hostport.contains('@') || hostport.contains(char::is_whitespace) {
            return Err("forgeprobe base_url has no valid host".into());
        }
    }
    if !token_ref.is_empty() {
        let name = token_ref.strip_prefix("env:")
            .ok_or("forgeprobe token_ref must be env:NAME (never a plaintext token)")?;
        if name.is_empty()
            || !name.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        {
            return Err("forgeprobe token_ref env name must be [A-Z_][A-Z0-9_]*".into());
        }
    }
    Ok(())
}

/// Find a ForgeProbe check (GET /api/checks items[]) matching an
/// external check spec: by check_id, else kind+target, else name.
pub fn match_probe_check<'a>(items: &'a [Value], spec: &Value) -> Option<&'a Value> {
    let want_kind = spec.get("probe_kind").and_then(|v| v.as_str())
        .and_then(normalize_probe_kind);
    if let Some(id) = spec.get("check_id").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        if let Some(it) = items.iter().find(|it| it["id"].as_str() == Some(id)) {
            return Some(it);
        }
        return None;
    }
    if let Some(target) = spec.get("target").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        let found = items.iter().find(|it| {
            it["target"].as_str() == Some(target)
                && want_kind.map(|k| it["kind"].as_str() == Some(k)).unwrap_or(true)
        });
        if found.is_some() {
            return found;
        }
    }
    if let Some(name) = spec.get("probe_name").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
        return items.iter().find(|it| {
            it["name"].as_str() == Some(name)
                && want_kind.map(|k| it["kind"].as_str() == Some(k)).unwrap_or(true)
        });
    }
    None
}

/// Map a ForgeProbe check row to a ForgeWitness verdict.
/// OK->PASS, PROBLEM->FAIL, UNKNOWN/missing/stale->UNKNOWN.
/// ForgeProbe down is handled by the caller as UNKNOWN, never PASS.
pub fn probe_verdict(item: Option<&Value>, now: i64) -> (String, String, Value) {
    let Some(it) = item else {
        return ("UNKNOWN".into(),
                "forgeprobe check not found (no matching ping/DNS/HTTP/port check)".into(),
                json!({"source": "forgeprobe", "found": false}));
    };
    let status = it["last_status"].as_str().unwrap_or("UNKNOWN");
    let last_run = it["last_run"].as_i64();
    let interval = it["interval_s"].as_i64().unwrap_or(60);
    let stale_after = (interval * 3).max(900);
    let actual = json!({
        "source": "forgeprobe", "found": true,
        "probe_check_id": it["id"], "probe_name": it["name"],
        "probe_kind": it["kind"], "target": it["target"],
        "last_status": status, "last_message": it["last_message"],
        "last_value": it["last_value"], "last_run": last_run,
    });
    if let Some(lr) = last_run {
        if now - lr > stale_after {
            return ("UNKNOWN".into(),
                    format!("forgeprobe verdict stale: last_run {lr}, age {}s > {stale_after}s", now - lr),
                    actual);
        }
    } else {
        return ("UNKNOWN".into(), "forgeprobe check never ran".into(), actual);
    }
    match status {
        "OK" => ("PASS".into(), "forgeprobe external test OK".into(), actual),
        "PROBLEM" => ("FAIL".into(), "forgeprobe external test PROBLEM".into(), actual),
        _ => ("UNKNOWN".into(), format!("forgeprobe status {status}"), actual),
    }
}
/// Sample document injected into the engine for an external check.
pub fn external_sample(verdict: &str, reason: &str, actual: &Value) -> String {
    json!({"status": match verdict { "PASS" => "OK", "FAIL" => "PROBLEM", _ => "UNKNOWN" },
           "verdict": verdict, "reason": reason, "actual": actual}).to_string()
}

// ---------------- Upgrade soak ----------------
pub fn validate_soak(body: &Value) -> Result<Value, String> {
    let duration = body.get("duration_secs").and_then(|v| v.as_i64()).unwrap_or(1800);
    let interval = body.get("interval_secs").and_then(|v| v.as_i64()).unwrap_or(300);
    if !(1..=86400).contains(&duration) {
        return Err("soak duration_secs must be 1..=86400 (default 1800)".into());
    }
    if interval < 1 || interval > duration.max(1) && duration >= 60 {
        return Err("soak interval_secs must be >=1 and <= duration (default 300)".into());
    }
    if interval > 3600 {
        return Err("soak interval_secs must be <=3600".into());
    }
    let reruns = ((duration + interval - 1) / interval).clamp(1, 288);
    Ok(json!({"duration_secs": duration, "interval_secs": interval,
              "planned_reruns": reruns,
              "note": "Verified only after soak PASS; FAIL/UNKNOWN blocks verified, rollback offered only, never auto"}))
}

const CRASH_MARKERS: &[&str] = &["crash", "core dump", "traceback", "kernel panic", "fatal error"];
fn numeric_actual(actual: &Value) -> Option<f64> {
    if let Some(n) = actual.as_f64() {
        return Some(n);
    }
    actual.get("field_values")?.as_array()?.iter().find_map(|v| {
        v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))
    })
}

/// Delta verdict of one soak re-run vs the post-check baseline:
/// flap (PASS->FAIL or identity/state/version actual change),
/// error-counter increase, or new crash markers = FAIL;
/// UNKNOWN re-run = UNKNOWN (blocks verified); else PASS.
pub fn soak_delta(
    baseline: &[Value],
    rerun: &[Value],
    volatility: &std::collections::BTreeMap<String, String>,
    baseline_samples: &std::collections::BTreeMap<String, String>,
    rerun_samples: &std::collections::BTreeMap<String, String>,
) -> (String, Vec<Value>) {
    let mut deltas = Vec::new();
    let mut verdict = "PASS".to_string();
    for r in rerun {
        let name = r["name"].as_str().unwrap_or("").to_string();
        let base = baseline.iter().find(|b| b["name"].as_str() == Some(&name));
        let (bv, rv) = (base.map(|b| b["verdict"].as_str().unwrap_or("UNKNOWN")).unwrap_or("UNKNOWN"),
                        r["verdict"].as_str().unwrap_or("UNKNOWN"));
        if bv == "NOT_APPLICABLE" && rv == "NOT_APPLICABLE" {
            continue;
        }
        let mut kind: Option<(&str, &str)> = None; // (delta kind, verdict)
        if rv == "FAIL" && bv != "FAIL" {
            kind = Some(("flap", "FAIL"));
        } else if rv == "UNKNOWN" {
            kind = Some(("unknown", "UNKNOWN"));
        } else if bv == "PASS" && rv == "PASS" {
            let vol = volatility.get(&name).map(|s| s.as_str()).unwrap_or("state");
            let ba = base.map(|b| &b["actual"]).cloned().unwrap_or(Value::Null);
            // External verdict actuals carry volatile probe metadata
            // (last_run/latency): PASS->PASS is not a flap.
            if r["kind"].as_str() != Some("external")
                && matches!(vol, "identity" | "state" | "version")
                && crate::canonical(&ba) != crate::canonical(&r["actual"])
            {
                kind = Some(("flap_actual_changed", "FAIL"));
            }
            let lower = name.to_lowercase();
            if kind.is_none()
                && (lower.contains("error") || lower.contains("discard") || lower.contains("flap"))
            {
                if let (Some(a), Some(b)) = (numeric_actual(&ba), numeric_actual(&r["actual"])) {
                    if b > a {
                        kind = Some(("error_counter_increase", "FAIL"));
                    }
                }
            }
        }
        if kind.is_none() {
            if let Some(sample) = rerun_samples.get(&name) {
                let low = sample.to_lowercase();
                let base_low = baseline_samples.get(&name)
                    .map(|s| s.to_lowercase()).unwrap_or_default();
                if CRASH_MARKERS.iter().any(|m| low.contains(m) && !base_low.contains(m)) {
                    kind = Some(("crash_marker_new", "FAIL"));
                }
            }
        }
        if let Some((k, v)) = kind {
            deltas.push(json!({"check": name, "delta": k,
                               "baseline_verdict": bv, "soak_verdict": rv,
                               "baseline_actual": base.map(|b| b["actual"].clone()).unwrap_or(Value::Null),
                               "soak_actual": r["actual"]}));
            if v == "FAIL" {
                verdict = "FAIL".into();
            } else if verdict == "PASS" {
                verdict = "UNKNOWN".into();
            }
        }
    }
    if rerun.iter().all(|r| r["verdict"].as_str() == Some("NOT_APPLICABLE")) || rerun.is_empty() {
        verdict = "UNKNOWN".into(); // zero applicable soak = UNKNOWN
        deltas.push(json!({"check": "*", "delta": "zero_applicable", "soak_verdict": "UNKNOWN"}));
    }
    (verdict, deltas)
}

// ---------------- Retention ----------------
/// Cutoffs (epoch secs) for raw/parsed/verdict purge tiers.
pub fn retention_cutoffs(now: i64, raw_days: f64, parsed_days: f64, verdict_days: f64)
    -> (i64, i64, i64)
{
    let cut = |d: f64| now - (d * 86400.0) as i64;
    (cut(raw_days), cut(parsed_days), cut(verdict_days))
}
