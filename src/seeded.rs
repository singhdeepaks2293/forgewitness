//! M3 seeded whole-router packs (plan 5): one per vendor, built-in and
//! seedable via API+GUI. Checks carry `group` + `service`; a run's
//! selector (configured_services) auto-includes only configured
//! services — the rest are NOT APPLICABLE with reason/source/timestamp
//! (A3), never PASS. Applicable-in-pre -> N/A-in-post stays FAIL via
//! the M1/M2 compare algebra. Fixture/fake-SSH proven only; fixture
//! outputs are scripted, not claimed byte-exact vendor output.
use serde_json::{json, Map, Value};

pub const SERVICES: &[&str] = &[
    "interfaces", "bgp", "mpbgp", "ospf", "routing", "ipsec", "gre",
    "health", "management",
];

fn chk(name: &str, group: &str, service: &str, cat: &str, parse: &str,
       expect: Value, volatility: &str, params: Value) -> Value {
    let mut c = json!({"name": name, "group": group, "service": service,
        "stage": "both", "catalogue_id": cat, "parse": parse,
        "expect": expect, "on_fail": "block", "volatility": volatility});
    if params.as_object().map(|m| !m.is_empty()).unwrap_or(false) {
        c["params"] = params;
    }
    c
}
fn raw(op: &str, value: &str) -> Value { json!({"op": op, "value": value}) }
fn tf(op: &str, field: &str, value: Value) -> Value {
    json!({"op": op, "field": field, "value": value})
}

/// Whole-router pack document for a vendor (unvalidated; caller runs
/// validate_pack). Intent defaults are visible and overridable.
pub fn whole_router_pack(vendor: &str) -> Option<Value> {
    let (iface, tunnel_iface, version_token) = match vendor {
        "eos" => ("Ethernet1/1", "Tunnel0", "EOS"),
        "iosxe" => ("GigabitEthernet0/0/0", "Tunnel0", "IOS"),
        "junos" => ("ge-0/0/0", "gr-0/0/0", "Junos"),
        "fortios" => ("port1", "gre1", "FortiOS"),
        _ => return None,
    };
    let id = |suffix: &str| format!("{vendor}.{suffix}");
    let peer = json!({"peer": {"intent": "peer"}});
    let iface_p = json!({"interface": {"intent": "interface"}});
    let tunnel_p = if vendor == "fortios" { json!({}) }
        else { json!({"interface": {"intent": "tunnel_interface"}}) };
    let ipsec_counter_p = if vendor == "fortios" {
        json!({"tunnel": {"intent": "tunnel_name"}})
    } else { json!({}) };
    // MP-BGP: Junos route-summary tables vs peer-state summaries elsewhere.
    let mpbgp = if vendor == "junos" {
        chk("mpbgp-families", "mp-bgp", "mpbgp", &id("mpbgp.summary"), "raw",
            raw("regex", r"bgp\.l3vpn\.0|inet6\.0"), "state", json!({}))
    } else {
        chk("mpbgp-established", "mp-bgp", "mpbgp", &id("mpbgp.summary"),
            "textfsm", tf("field_eq", "STATE", json!("Established")), "state", json!({}))
    };
    let checks = vec![
        chk("version", "health", "health", &id("version"), "raw",
            raw("contains", version_token), "version", json!({})),
        chk("interface-up", "interfaces", "interfaces", &id("interface.status"),
            "raw", raw("regex", r"(?i)\b(up|connected)\b"), "state", iface_p.clone()),
        chk("interfaces-summary-up", "interfaces", "interfaces",
            &id("interfaces.summary"), "raw",
            raw("regex", r"(?i)\b(up|connected)\b"), "state", json!({})),
        chk("interface-errors-zero", "interfaces", "interfaces",
            &id("interface.counters"), "raw",
            raw("regex", r"(?i)input errors: 0\b"), "monotonic_counter", iface_p),
        chk("bgp-established", "bgp", "bgp", &id("bgp.summary"), "textfsm",
            tf("field_eq", "STATE", json!("Established")), "state", json!({})),
        chk("bgp-prefixes-received-count", "bgp", "bgp", &id("bgp.summary"),
            "textfsm", tf("field_gte", "PREFIXES", json!(1)), "state", json!({})),
        chk("bgp-received-routes", "bgp", "bgp", &id("bgp.received"), "raw",
            raw("regex", r"\d+\.\d+\.\d+\.\d+/\d+"), "state", peer.clone()),
        chk("bgp-sent-routes", "bgp", "bgp", &id("bgp.sent"), "raw",
            raw("regex", r"\d+\.\d+\.\d+\.\d+/\d+"), "state", peer),
        mpbgp,
        chk("ospf-neighbours-full", "ospf", "ospf", &id("ospf.neighbors"),
            "textfsm", tf("field_contains", "STATE", json!("Full")), "state", json!({})),
        chk("ospf-routes", "ospf", "ospf", &id("ospf.routes"), "raw",
            raw("regex", r"\d+\.\d+\.\d+\.\d+/\d+"), "state", json!({})),
        chk("default-route", "routing", "routing", &id("route.default"), "raw",
            raw("regex", r"0\.0\.0\.0/0|default"), "state", json!({})),
        chk("ipsec-sa-up", "ipsec", "ipsec", &id("ipsec.sa"), "raw",
            raw("regex", r"(?i)(sa|tunnel)[^\n]*(up|established|active)"),
            "state", json!({})),
        chk("ipsec-counters-moving", "ipsec", "ipsec", &id("ipsec.counters"),
            "raw", raw("regex",
                r"(?is)encrypt[^\d]*[1-9]\d*.*decrypt[^\d]*[1-9]\d*"),
            "monotonic_counter", ipsec_counter_p),
        chk("gre-tunnel-up", "gre", "gre", &id("gre.tunnel"), "raw",
            raw("regex", r"(?i)\bup\b"), "state", tunnel_p.clone()),
        chk("gre-counters-moving", "gre", "gre", &id("gre.tunnel"), "raw",
            raw("regex", r"(?is)input packets[^\d]*[1-9]\d*.*output packets[^\d]*[1-9]\d*"),
            "monotonic_counter", tunnel_p),
        chk("health-cpu", "health", "health", &id("health.cpu"), "raw",
            raw("regex", r"(?i)cpu[^\d]*(\d|[1-8]\d)\s*%"), "volatile", json!({})),
        chk("health-memory", "health", "health", &id("health.memory"), "raw",
            raw("regex", r"(?i)(memory|mem)[^\d]*(\d|[1-8]\d)\s*%"),
            "volatile", json!({})),
        chk("mgmt-ntp", "management", "management", &id("mgmt.ntp"), "raw",
            raw("regex", r"(?i)synchron|stratum"), "state", json!({})),
        chk("mgmt-snmp", "management", "management", &id("mgmt.snmp"), "raw",
            raw("regex", r"(?i)snmp (enabled|agent|statistics|sysinfo)"),
            "state", json!({})),
        chk("mgmt-syslog", "management", "management", &id("mgmt.syslog"),
            "raw", raw("regex", r"(?i)(syslog|logging)[^\n]*(enabled|server|to)"),
            "state", json!({})),
        chk("mgmt-ssh", "management", "management", &id("mgmt.ssh"), "raw",
            raw("regex", r"(?i)ssh[^\n]*(enabled|listening|port:? 22)"),
            "state", json!({})),
    ];
    Some(json!({
        "name": format!("whole-router-{vendor}"),
        "vendor": vendor, "role": "router",
        "intent_schema": {
            "peer": {"type": "ip", "default": "10.0.0.1"},
            "interface": {"type": "interface", "default": iface},
            "tunnel_interface": {"type": "interface", "default": tunnel_iface},
            "tunnel_name": {"type": "string", "default": "ipsec1"},
        },
        "checks": checks,
    }))
}

pub fn seeded_catalogue() -> Value {
    let packs: Vec<Value> = crate::VENDORS.iter().map(|v| {
        let pack = whole_router_pack(v).unwrap();
        json!({"vendor": v, "name": pack["name"],
               "checks": pack["checks"].as_array().map(|a| a.len()).unwrap_or(0),
               "services": SERVICES,
               "groups": ["interfaces","bgp","mp-bgp","ospf","routing",
                          "ipsec","gre","health","management"]})
    }).collect();
    json!({"seeded_packs": packs, "tier": crate::TIER,
           "note": "built-in whole-router packs; seed via POST /api/packs/seeded/{vendor}; selector auto-includes only configured services"})
}

/// Derive per-check selectors from configured services (A3): checks
/// whose service is not configured are NOT APPLICABLE with reason,
/// source and source timestamp. Stale source_ts -> engine UNKNOWN.
pub fn selectors_for_services(pack: &Value, configured: &[String],
                              source: &str, source_ts: i64) -> Map<String, Value> {
    let mut out = Map::new();
    if let Some(checks) = pack.get("checks").and_then(|v| v.as_array()) {
        for c in checks {
            if let Some(svc) = c.get("service").and_then(|v| v.as_str()) {
                if !configured.iter().any(|s| s == svc) {
                    let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    out.insert(name.into(), json!({
                        "applicable": false, "service": svc,
                        "reason": format!("service {svc} not configured (selector)"),
                        "source": source, "source_ts": source_ts }));
                }
            }
        }
    }
    out
}
