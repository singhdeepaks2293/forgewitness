//! ForgeWitness core: catalogue-only commands, pack model, Raw/TextFSM
//! engine, verdict algebra, compare, redaction (M1), read-only SSH
//! collection with pinned host keys (M2, src/collect.rs), M3
//! whole-router seeded packs, Junos/FortiOS catalogue, YAML authoring
//! and a TextFSM parity corpus, M4 ForgeCTM adapter gate semantics +
//! scoped adapter actor, plus M5 scheduled deep checks (records, not
//! alerts), ForgeProbe external tests and upgrade soak
//! (mock/fixture/fake-ssh proven; live ForgeCTM smoke fixture-tier).
//! No real device contact is claimed.
//! Plan: docs/plan-v2.2.md (11A/11B/11C normative).
pub mod collect;
pub mod m5;
pub mod seeded;
pub mod textfsm;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const CONTRACT: &str = "forgecheck/1"; // name-independent wire id (E2)
pub const CATALOGUE_VERSION: &str = "catalogue/2"; // M3: Junos/FortiOS + MP-BGP/IPsec/GRE/health
pub const ENGINE_VERSION: &str = "forgewitness-engine/2 textfsm-subset/1";
pub const VERSION: &str = "0.5.0";
pub const TIER: &str = "fake-ssh"; // proven vs fixture/fake ssh shim + mock ForgeProbe + live ForgeCTM smoke (fixture tier); no real device verified
pub const FRESHNESS_TTL_SECS: i64 = 900; // inventory/intent N/A source (P1-c)
pub const PRE_RUN_TTL_SECS: i64 = 3600;
pub const RUN_TTL_SECS: i64 = 86400;
pub const MAX_SAMPLE_BYTES: usize = 262_144;

pub fn sha256_hex(s: &str) -> String {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    hex::encode(h.finalize())
}
/// Canonical JSON: sorted keys recursively.
pub fn canonical(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| format!("{}:{}", serde_json::to_string(k).unwrap(), canonical(&m[*k])))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        Value::Array(a) => format!(
            "[{}]",
            a.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        other => serde_json::to_string(other).unwrap(),
    }
}

// ---------------- Catalogue (A1: curated, versioned, no free-form) --------
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Param {
    pub name: String,
    pub kind: String, // ip|int|interface|enum|string
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub values: Vec<String>, // enum
    #[serde(default)]
    pub min: Option<i64>,
    #[serde(default)]
    pub max: Option<i64>,
    #[serde(default)]
    pub pattern: Option<String>, // string
}
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CatalogueEntry {
    pub id: String,
    pub vendor: String, // eos|iosxe
    pub os: String,
    pub description: String,
    /// Internal template only; never accepted from API/GUI input.
    pub template: String,
    pub params: Vec<Param>,
    pub secret_class: String, // none|possible|secret-deny
    pub pagination_exception: Option<String>,
    pub parser: Option<String>, // built-in textfsm template id
}
fn p(name: &str, kind: &str, required: bool) -> Param {
    Param { name: name.into(), kind: kind.into(), required, values: vec![], min: None, max: None, pattern: None }
}
pub const VENDORS: &[&str] = &["eos", "iosxe", "junos", "fortios"];
/// Catalogue session-setup (pagination) exception per vendor (A1).
/// Applied by collection in the same SSH session, audited, never
/// user-supplied. FortiOS has no per-session pagination toggle that is
/// read-only (it is a config change), so it honestly has none.
pub fn session_setup_for(vendor: &str) -> Option<&'static str> {
    match vendor {
        "eos" | "iosxe" => Some("terminal length 0"),
        "junos" => Some("set cli screen-length 0"),
        _ => None, // fortios: no read-only per-session pagination toggle
    }
}
fn e(id: &str, vendor: &str, desc: &str, tpl: &str, params: Vec<Param>, secret: &str, parser: Option<&str>) -> CatalogueEntry {
    CatalogueEntry {
        id: id.into(), vendor: vendor.into(),
        os: match vendor { "eos" => "EOS", "iosxe" => "IOS-XE", "junos" => "Junos", _ => "FortiOS" }.into(),
        description: desc.into(), template: tpl.into(), params,
        secret_class: secret.into(),
        pagination_exception: session_setup_for(vendor).map(|s| s.into()),
        parser: parser.map(|s| s.into()),
    }
}
fn ps(name: &str, pattern: &str) -> Param {
    Param { name: name.into(), kind: "string".into(), required: true,
            values: vec![], min: None, max: None, pattern: Some(pattern.into()) }
}
pub fn catalogue() -> Vec<CatalogueEntry> {
    vec![
        e("eos.version", "eos", "EOS version", "show version", vec![], "none", None),
        e("eos.bgp.summary", "eos", "BGP peer summary", "show ip bgp summary", vec![], "none", Some("eos_bgp_summary")),
        e("eos.bgp.neighbor", "eos", "BGP neighbor detail", "show ip bgp neighbors {peer}", vec![p("peer", "ip", true)], "none", None),
        e("eos.ospf.neighbors", "eos", "OSPF neighbors", "show ip ospf neighbor", vec![], "none", Some("ospf_neighbors")),
        e("eos.interface.status", "eos", "Interface status", "show interfaces {interface} status", vec![p("interface", "interface", true)], "none", Some("interface_status")),
        e("eos.vlan", "eos", "VLAN list", "show vlan", vec![], "none", Some("vlan_list")),
        e("eos.route.default", "eos", "Default route", "show ip route 0.0.0.0/0", vec![], "none", None),
        e("eos.running-config", "eos", "Running config (secret-bearing, denied)", "show running-config", vec![], "secret-deny", None),
        e("iosxe.version", "iosxe", "IOS-XE version", "show version", vec![], "none", None),
        e("iosxe.bgp.summary", "iosxe", "BGP peer summary", "show ip bgp summary", vec![], "none", Some("iosxe_bgp_summary")),
        e("iosxe.bgp.neighbor", "iosxe", "BGP neighbor detail", "show ip bgp neighbors {peer}", vec![p("peer", "ip", true)], "none", None),
        e("iosxe.ospf.neighbors", "iosxe", "OSPF neighbors", "show ip ospf neighbor", vec![], "none", Some("ospf_neighbors")),
        e("iosxe.interface", "iosxe", "Interface detail", "show interfaces {interface}", vec![p("interface", "interface", true)], "none", Some("interface_status")),
        e("iosxe.vlan", "iosxe", "VLAN brief", "show vlan brief", vec![], "none", Some("vlan_list")),
        e("iosxe.route.default", "iosxe", "Default route", "show ip route 0.0.0.0", vec![], "none", None),
        e("iosxe.running-config", "iosxe", "Running config (secret-bearing, denied)", "show running-config", vec![], "secret-deny", None),
        // ---- M3 EOS expansion: MP-BGP/IPsec/GRE/health/management ----
        e("eos.bgp.received", "eos", "BGP prefixes received from peer", "show ip bgp neighbors {peer} received-routes", vec![p("peer", "ip", true)], "none", None),
        e("eos.bgp.sent", "eos", "BGP prefixes advertised to peer", "show ip bgp neighbors {peer} advertised-routes", vec![p("peer", "ip", true)], "none", None),
        e("eos.mpbgp.summary", "eos", "MP-BGP VPNv4 peer summary", "show bgp vpn-ipv4 summary", vec![], "none", Some("eos_bgp_summary")),
        e("eos.ospf.routes", "eos", "OSPF routes", "show ip ospf route", vec![], "none", None),
        e("eos.ipsec.sa", "eos", "IPsec security associations", "show ipsec sa", vec![], "none", None),
        e("eos.ipsec.counters", "eos", "IPsec SA encrypt/decrypt counters", "show ipsec sa detail", vec![], "none", None),
        e("eos.gre.tunnel", "eos", "GRE tunnel interface + counters", "show interfaces {interface}", vec![p("interface", "interface", true)], "none", None),
        e("eos.interface.counters", "eos", "Interface error counters", "show interfaces {interface} counters errors", vec![p("interface", "interface", true)], "none", None),
        e("eos.interfaces.summary", "eos", "All interfaces status", "show interfaces status", vec![], "none", Some("interface_status")),
        e("eos.health.cpu", "eos", "CPU health", "show processes top once", vec![], "none", None),
        e("eos.health.memory", "eos", "Memory health", "show version detail", vec![], "none", None),
        e("eos.mgmt.ntp", "eos", "NTP status", "show ntp status", vec![], "none", None),
        e("eos.mgmt.snmp", "eos", "SNMP status", "show snmp", vec![], "none", None),
        e("eos.mgmt.syslog", "eos", "Syslog/logging status", "show logging", vec![], "none", None),
        e("eos.mgmt.ssh", "eos", "SSH management status", "show management ssh", vec![], "none", None),
        // ---- M3 IOS-XE expansion ----
        e("iosxe.interface.status", "iosxe", "Interface status", "show interfaces {interface}", vec![p("interface", "interface", true)], "none", Some("interface_status")),
        e("iosxe.bgp.received", "iosxe", "BGP prefixes received from peer", "show ip bgp neighbors {peer} received-routes", vec![p("peer", "ip", true)], "none", None),
        e("iosxe.bgp.sent", "iosxe", "BGP prefixes advertised to peer", "show ip bgp neighbors {peer} advertised-routes", vec![p("peer", "ip", true)], "none", None),
        e("iosxe.mpbgp.summary", "iosxe", "MP-BGP VPNv4 peer summary", "show ip bgp vpnv4 all summary", vec![], "none", Some("iosxe_bgp_summary")),
        e("iosxe.ospf.routes", "iosxe", "OSPF routes in RIB", "show ip route ospf", vec![], "none", None),
        e("iosxe.ipsec.sa", "iosxe", "IPsec security associations", "show crypto ipsec sa", vec![], "none", None),
        e("iosxe.ipsec.counters", "iosxe", "IPsec SA encrypt/decrypt counters", "show crypto ipsec sa detail", vec![], "none", None),
        e("iosxe.gre.tunnel", "iosxe", "GRE tunnel interface + counters", "show interfaces {interface}", vec![p("interface", "interface", true)], "none", None),
        e("iosxe.interface.counters", "iosxe", "Interface error counters", "show interfaces {interface} counters errors", vec![p("interface", "interface", true)], "none", None),
        e("iosxe.interfaces.summary", "iosxe", "All interfaces status", "show interfaces status", vec![], "none", Some("interface_status")),
        e("iosxe.health.cpu", "iosxe", "CPU health", "show processes cpu sorted", vec![], "none", None),
        e("iosxe.health.memory", "iosxe", "Memory health", "show processes memory sorted", vec![], "none", None),
        e("iosxe.mgmt.ntp", "iosxe", "NTP status", "show ntp status", vec![], "none", None),
        e("iosxe.mgmt.snmp", "iosxe", "SNMP status", "show snmp", vec![], "none", None),
        e("iosxe.mgmt.syslog", "iosxe", "Syslog/logging status", "show logging", vec![], "none", None),
        e("iosxe.mgmt.ssh", "iosxe", "SSH management status", "show ip ssh", vec![], "none", None),
        // ---- M3 Junos (show only) ----
        e("junos.version", "junos", "Junos version", "show version", vec![], "none", None),
        e("junos.bgp.summary", "junos", "BGP peer summary", "show bgp summary", vec![], "none", Some("junos_bgp_summary")),
        e("junos.bgp.neighbor", "junos", "BGP neighbor detail", "show bgp neighbor {peer}", vec![p("peer", "ip", true)], "none", None),
        e("junos.bgp.received", "junos", "BGP prefixes received from peer", "show route receive-protocol bgp {peer}", vec![p("peer", "ip", true)], "none", None),
        e("junos.bgp.sent", "junos", "BGP prefixes advertised to peer", "show route advertising-protocol bgp {peer}", vec![p("peer", "ip", true)], "none", None),
        e("junos.mpbgp.summary", "junos", "MP-BGP address-family route tables", "show route summary", vec![], "none", None),
        e("junos.ospf.neighbors", "junos", "OSPF neighbours", "show ospf neighbor", vec![], "none", Some("junos_ospf_neighbors")),
        e("junos.ospf.routes", "junos", "OSPF routes", "show route protocol ospf", vec![], "none", None),
        e("junos.route.default", "junos", "Default route", "show route 0.0.0.0/0", vec![], "none", None),
        e("junos.ipsec.sa", "junos", "IPsec security associations", "show security ipsec security-associations", vec![], "none", None),
        e("junos.ipsec.counters", "junos", "IPsec encrypt/decrypt counters", "show security ipsec statistics", vec![], "none", None),
        e("junos.gre.tunnel", "junos", "GRE tunnel interface + counters", "show interfaces {interface}", vec![p("interface", "interface", true)], "none", None),
        e("junos.interface.status", "junos", "Interface status (terse)", "show interfaces {interface} terse", vec![p("interface", "interface", true)], "none", None),
        e("junos.interface.counters", "junos", "Interface error counters", "show interfaces {interface} extensive", vec![p("interface", "interface", true)], "none", None),
        e("junos.interfaces.summary", "junos", "All interfaces (terse)", "show interfaces terse", vec![], "none", None),
        e("junos.health.cpu", "junos", "Routing-engine CPU health", "show chassis routing-engine", vec![], "none", None),
        e("junos.health.memory", "junos", "Memory health", "show system memory", vec![], "none", None),
        e("junos.mgmt.ntp", "junos", "NTP status", "show ntp status", vec![], "none", None),
        e("junos.mgmt.snmp", "junos", "SNMP statistics", "show snmp statistics", vec![], "none", None),
        e("junos.mgmt.syslog", "junos", "Syslog messages (possible secrets, redacted)", "show log messages", vec![], "possible", None),
        e("junos.mgmt.ssh", "junos", "SSH management connections", "show system connections", vec![], "none", None),
        e("junos.configuration", "junos", "Full configuration (secret-bearing, denied)", "show configuration", vec![], "secret-deny", None),
        // ---- M3 FortiOS (get/show only) ----
        e("fortios.version", "fortios", "FortiOS system status/version", "get system status", vec![], "none", None),
        e("fortios.bgp.summary", "fortios", "BGP peer summary", "get router info bgp summary", vec![], "none", Some("fortios_bgp_summary")),
        e("fortios.bgp.neighbor", "fortios", "BGP neighbor detail", "get router info bgp neighbors {peer}", vec![p("peer", "ip", true)], "none", None),
        e("fortios.bgp.received", "fortios", "BGP prefixes received from peer", "get router info bgp neighbors {peer} received-routes", vec![p("peer", "ip", true)], "none", None),
        e("fortios.bgp.sent", "fortios", "BGP prefixes advertised to peer", "get router info bgp neighbors {peer} advertised-routes", vec![p("peer", "ip", true)], "none", None),
        e("fortios.mpbgp.summary", "fortios", "MP-BGP IPv6 peer summary", "get router info6 bgp summary", vec![], "none", Some("fortios_bgp_summary")),
        e("fortios.ospf.neighbors", "fortios", "OSPF neighbours", "get router info ospf neighbor", vec![], "none", Some("fortios_ospf_neighbors")),
        e("fortios.ospf.routes", "fortios", "OSPF routes", "get router info routing-table ospf", vec![], "none", None),
        e("fortios.route.default", "fortios", "Default route", "get router info routing-table details 0.0.0.0/0", vec![], "none", None),
        e("fortios.ipsec.sa", "fortios", "IPsec tunnel summary", "get vpn ipsec tunnel summary", vec![], "none", None),
        e("fortios.ipsec.counters", "fortios", "IPsec encrypt/decrypt counters", "get vpn ipsec stats tunnel {tunnel}", vec![ps("tunnel", "[A-Za-z0-9_-]{1,32}")], "none", None),
        e("fortios.gre.tunnel", "fortios", "GRE tunnels + counters", "get system gre-tunnel", vec![], "none", None),
        e("fortios.interface.status", "fortios", "Interface status", "get system interface {interface}", vec![p("interface", "interface", true)], "none", None),
        e("fortios.interface.counters", "fortios", "Interface counters", "get system interface {interface}", vec![p("interface", "interface", true)], "none", None),
        e("fortios.interfaces.summary", "fortios", "All interfaces", "get system interface", vec![], "none", None),
        e("fortios.health.cpu", "fortios", "CPU health", "get system performance status", vec![], "none", None),
        e("fortios.health.memory", "fortios", "Memory health", "get system performance status", vec![], "none", None),
        e("fortios.mgmt.ntp", "fortios", "NTP status", "get system ntp status", vec![], "none", None),
        e("fortios.mgmt.snmp", "fortios", "SNMP sysinfo", "get system snmp sysinfo", vec![], "none", None),
        e("fortios.mgmt.syslog", "fortios", "Syslog settings", "get log syslogd setting", vec![], "none", None),
        e("fortios.mgmt.ssh", "fortios", "SSH management (admin-ssh-port)", "get system global", vec![], "none", None),
        e("fortios.full-configuration", "fortios", "Full configuration (secret-bearing, denied)", "show full-configuration", vec![], "secret-deny", None),
    ]
}
pub fn catalogue_entry(id: &str) -> Option<CatalogueEntry> {
    catalogue().into_iter().find(|c| c.id == id)
}

const DANGEROUS: &[char] = &[';', '|', '\n', '\r', '`', '$', '>', '<', '&', '(', ')', '{', '}', '\\', '"', '\'', '!', '#'];
const ABBREV_DENY: &[&str] = &[
    "conf", "config", "configure", "wr", "write", "reload", "copy", "debug",
    "run", "do", "start-shell", "bash", "shell", "tee", "append", "redirect",
    "erase", "delete", "format", "enable", "terminal", "no", "shutdown",
];
/// Validate one typed value. Intent variables are an injection surface (A1).
pub fn validate_typed(kind: &str, value: &Value, param: Option<&Param>) -> Result<String, String> {
    let s = match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => return Err("value must be scalar".into()),
    };
    if s.is_empty() || s.len() > 128 {
        return Err("value empty or too long".into());
    }
    if s.chars().any(|c| DANGEROUS.contains(&c) || c.is_control()) {
        return Err(format!("value rejected: dangerous character in '{s}'"));
    }
    for tok in s.split(|c: char| c.is_whitespace() || c == '/') {
        if ABBREV_DENY.contains(&tok.to_lowercase().as_str()) {
            return Err(format!("value rejected: denied token '{tok}'"));
        }
    }
    match kind {
        "ip" => {
            s.parse::<std::net::IpAddr>().map_err(|_| format!("not an IP: {s}"))?;
        }
        "int" => {
            let n: i64 = s.parse().map_err(|_| format!("not an int: {s}"))?;
            if let Some(prm) = param {
                if prm.min.map(|m| n < m).unwrap_or(false) || prm.max.map(|m| n > m).unwrap_or(false) {
                    return Err(format!("int out of range: {n}"));
                }
            }
        }
        "interface" => {
            let re = Regex::new(r"^[A-Za-z][A-Za-z0-9._-]{0,30}(/[0-9]{1,3}){0,3}$").unwrap();
            if !re.is_match(&s) {
                return Err(format!("not an interface name: {s}"));
            }
        }
        "enum" => {
            if let Some(prm) = param {
                if !prm.values.is_empty() && !prm.values.contains(&s) {
                    return Err(format!("enum value not allowed: {s}"));
                }
            }
        }
        "string" => {
            if s.contains(char::is_whitespace) {
                return Err("string value must be single token".into());
            }
            if let Some(pat) = param.and_then(|prm| prm.pattern.clone()) {
                let re = Regex::new(&format!("^(?:{pat})$")).map_err(|e| e.to_string())?;
                if !re.is_match(&s) {
                    return Err(format!("string does not match pattern: {s}"));
                }
            }
        }
        _ => return Err(format!("unknown type {kind}")),
    }
    Ok(s)
}
/// Expand catalogue template with validated params (post-interpolation
/// validation: final command must be exactly template-shaped, show-only).
pub fn expand_command(entry: &CatalogueEntry, params: &Map<String, Value>) -> Result<String, String> {
    if entry.secret_class == "secret-deny" {
        return Err(format!("catalogue command {} denied: secret-bearing output", entry.id));
    }
    let mut cmd = entry.template.clone();
    for prm in &entry.params {
        match params.get(&prm.name) {
            Some(v) => {
                let val = validate_typed(&prm.kind, v, Some(prm))?;
                cmd = cmd.replace(&format!("{{{}}}", prm.name), &val);
            }
            None if prm.required => return Err(format!("missing param {}", prm.name)),
            None => {}
        }
    }
    for k in params.keys() {
        if !entry.params.iter().any(|prm| &prm.name == k) {
            return Err(format!("unknown param {k} for {}", entry.id));
        }
    }
    if cmd.contains('{') || cmd.contains('}') {
        return Err("unexpanded placeholder".into());
    }
    // Post-interpolation: show/display/get-only (plan 7), no chaining.
    let read_only = ["show ", "display ", "get "].iter().any(|pfx| cmd.starts_with(pfx));
    if !read_only || cmd.chars().any(|c| DANGEROUS.contains(&c) || c.is_control()) {
        return Err(format!("expanded command rejected: {cmd}"));
    }
    for tok in cmd.split_whitespace() {
        if ABBREV_DENY.contains(&tok.to_lowercase().as_str()) {
            return Err(format!("expanded command denied token {tok}"));
        }
    }
    Ok(cmd)
}

// ---------------- Redaction (A2: in memory, before any persistence) -------
pub fn redact(input: &str) -> String {
    let patterns: Vec<Regex> = vec![
        Regex::new(r"(?i)\b(password|passwd|secret|community|snmp-server community|key-string|pre-shared-key|psk|token|api[-_]?key)\b(\s+\d+)?\s+\S+").unwrap(),
        Regex::new(r"(?i)\b(type\s*7|7)\s+[0-9A-Fa-f]{8,}").unwrap(),
        Regex::new(r"(?i)authorization:\s*\S+(\s+\S+)?").unwrap(),
        Regex::new(r"-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----").unwrap(),
    ];
    let mut out = input.to_string();
    out = patterns[0].replace_all(&out, "$1 [REDACTED]").to_string();
    out = patterns[1].replace_all(&out, "$1 [REDACTED]").to_string();
    out = patterns[2].replace_all(&out, "Authorization: [REDACTED]").to_string();
    out = patterns[3].replace_all(&out, "[REDACTED PRIVATE KEY]").to_string();
    out
}
pub fn evidence_hash(redacted: &str) -> String {
    sha256_hex(redacted)
}

// ---------------- Pack model + validation ---------------------------------
pub const RAW_OPS: &[&str] = &["contains", "not_contains", "regex"];
pub const TF_OPS: &[&str] = &["row_exists", "row_not_exists", "field_eq", "field_ne", "field_contains", "field_gte", "field_lte", "row_count_gte", "row_count_eq", "set_same_as_pre"];
pub const COMPARE_OPS: &[&str] = &["same_as_pre", "gte_pre", "within_pct_pre", "count_same_as_pre", "no_new_since_pre", "traffic_counter_increasing", "error_counter_not_increasing"];
pub const VOLATILITY: &[&str] = &["identity", "set", "state", "version", "monotonic_counter", "volatile"];

fn reject_free_form(v: &Value, path: &str) -> Result<(), String> {
    match v {
        Value::Object(m) => {
            for (k, val) in m {
                if matches!(k.as_str(), "command" | "command_text" | "cmd" | "shell" | "exec") {
                    return Err(format!("free-form command field '{k}' at {path} banned (catalogue only)"));
                }
                reject_free_form(val, &format!("{path}.{k}"))?;
            }
            Ok(())
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                reject_free_form(x, &format!("{path}[{i}]"))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}
/// Validate a pack document. Returns normalized pack (defaults visible).
pub fn validate_pack(pack: &Value) -> Result<Value, String> {
    reject_free_form(pack, "pack")?;
    let obj = pack.as_object().ok_or("pack must be object")?;
    let name = obj.get("name").and_then(|v| v.as_str()).ok_or("pack.name required")?;
    if name.is_empty() || name.len() > 80 {
        return Err("pack.name invalid".into());
    }
    let vendor = obj.get("vendor").and_then(|v| v.as_str()).unwrap_or("eos");
    if !VENDORS.contains(&vendor) {
        return Err("pack.vendor must be eos|iosxe|junos|fortios".into());
    }
    // typed intent schema
    let mut intent_schema = Map::new();
    if let Some(schema) = obj.get("intent_schema") {
        for (k, spec) in schema.as_object().ok_or("intent_schema must be object")? {
            let kind = spec.get("type").and_then(|v| v.as_str()).ok_or("intent type required")?;
            if !matches!(kind, "ip" | "int" | "interface" | "enum" | "string") {
                return Err(format!("intent {k} bad type {kind}"));
            }
            if let Some(d) = spec.get("default") {
                validate_typed(kind, d, None)?;
            }
            intent_schema.insert(k.clone(), spec.clone());
        }
    }
    let checks = obj.get("checks").and_then(|v| v.as_array()).ok_or("pack.checks required")?;
    if checks.is_empty() || checks.len() > 500 {
        return Err("pack.checks must be 1..500".into());
    }
    let mut seen = std::collections::HashSet::new();
    for c in checks {
        let co = c.as_object().ok_or("check must be object")?;
        let cname = co.get("name").and_then(|v| v.as_str()).ok_or("check.name required")?;
        if !seen.insert(cname.to_string()) {
            return Err(format!("duplicate check {cname}"));
        }
        let stage = co.get("stage").and_then(|v| v.as_str()).unwrap_or("both");
        if !matches!(stage, "pre" | "post" | "both" | "health") {
            return Err(format!("check {cname} bad stage"));
        }
        // M5 external check: verdict consumed from ForgeProbe
        // (ping/DNS/HTTP/port). No catalogue command, no device SSH.
        let kind = co.get("kind").and_then(|v| v.as_str()).unwrap_or("catalogue");
        if kind == "external" {
            let ext = co.get("external").ok_or(format!("check {cname} external spec required"))?;
            let probe_kind = ext.get("probe_kind").and_then(|v| v.as_str()).unwrap_or("");
            if m5::normalize_probe_kind(probe_kind).is_none() {
                return Err(format!("check {cname} external.probe_kind must be icmp|ping|dns|http|tcp|port"));
            }
            let has_ref = ["check_id", "target", "probe_name"].iter()
                .any(|k| ext.get(k).and_then(|v| v.as_str()).map(|x| !x.is_empty()).unwrap_or(false));
            if !has_ref {
                return Err(format!("check {cname} external needs check_id, target, or probe_name"));
            }
            for k in ["check_id", "target", "probe_name"] {
                if let Some(v) = ext.get(k).and_then(|v| v.as_str()) {
                    if v.len() > 300 || v.chars().any(|c| c.is_control() || matches!(c, ';' | '|' | '`')) {
                        return Err(format!("check {cname} external.{k} invalid"));
                    }
                }
            }
            let exp = co.get("expect").cloned().unwrap_or(json!({"op": "external_ok"}));
            if exp.get("op").and_then(|v| v.as_str()) != Some("external_ok") {
                return Err(format!("check {cname} external expect.op must be external_ok"));
            }
            let on_fail = co.get("on_fail").and_then(|v| v.as_str()).unwrap_or("block");
            if !matches!(on_fail, "block" | "warn") {
                return Err(format!("check {cname} on_fail block|warn"));
            }
            if let Some(svc) = co.get("service") {
                let svc = svc.as_str().ok_or("check.service must be string")?;
                if !seeded::SERVICES.contains(&svc) {
                    return Err(format!("check {cname} unknown service {svc}"));
                }
            }
            continue;
        }
        if kind != "catalogue" {
            return Err(format!("check {cname} kind must be catalogue|external"));
        }
        let cmd_id = co.get("catalogue_id").and_then(|v| v.as_str()).ok_or("check.catalogue_id required (catalogue only)")?;
        let entry = catalogue_entry(cmd_id).ok_or(format!("unknown catalogue_id {cmd_id}"))?;
        if entry.vendor != vendor {
            return Err(format!("check {cname} catalogue vendor {} != pack vendor {vendor}", entry.vendor));
        }
        if let Some(svc) = co.get("service") {
            let svc = svc.as_str().ok_or("check.service must be string")?;
            if !seeded::SERVICES.contains(&svc) {
                return Err(format!("check {cname} unknown service {svc}"));
            }
        }
        if let Some(g) = co.get("group") {
            if g.as_str().map(|x| x.is_empty() || x.len() > 40).unwrap_or(true) {
                return Err(format!("check {cname} bad group"));
            }
        }
        if entry.secret_class == "secret-deny" {
            return Err(format!("check {cname} uses secret-deny command {cmd_id}"));
        }
        // params: literal typed values or {"intent":"var"}
        if let Some(params) = co.get("params") {
            for (k, v) in params.as_object().ok_or("params object")? {
                let prm = entry.params.iter().find(|prm| &prm.name == k)
                    .ok_or(format!("check {cname} unknown param {k}"))?;
                if let Some(var) = v.get("intent").and_then(|x| x.as_str()) {
                    if !intent_schema.contains_key(var) {
                        return Err(format!("check {cname} intent var {var} not in schema"));
                    }
                } else {
                    validate_typed(&prm.kind, v, Some(prm))?;
                }
            }
        }
        let mode = co.get("parse").and_then(|v| v.as_str()).unwrap_or("raw");
        if !matches!(mode, "raw" | "textfsm") {
            return Err(format!("check {cname} parse must be raw|textfsm"));
        }
        if mode == "textfsm" {
            let tpl = co.get("template").and_then(|v| v.as_str())
                .or(entry.parser.as_deref())
                .ok_or(format!("check {cname} textfsm needs template or catalogue parser"))?;
            // custom template text validated by subset parser at publish (A7)
            if tpl.contains('\n') {
                textfsm::validate_template(tpl)?;
            } else if textfsm::builtin_template(tpl).is_none() {
                return Err(format!("unknown builtin template {tpl}"));
            }
        }
        let exp = co.get("expect").ok_or("check.expect required")?;
        let op = exp.get("op").and_then(|v| v.as_str()).ok_or("expect.op required")?;
        let ok = if mode == "raw" { RAW_OPS.contains(&op) || COMPARE_OPS.contains(&op) }
                 else { TF_OPS.contains(&op) || COMPARE_OPS.contains(&op) };
        if !ok {
            return Err(format!("check {cname} bad expect op {op} for {mode}"));
        }
        if op == "regex" {
            let pat = exp.get("value").and_then(|v| v.as_str()).ok_or("regex value")?;
            if pat.len() > 200 { return Err("regex too long".into()); }
            Regex::new(pat).map_err(|e| e.to_string())?;
        }
        let on_fail = co.get("on_fail").and_then(|v| v.as_str()).unwrap_or("block");
        if !matches!(on_fail, "block" | "warn") {
            return Err(format!("check {cname} on_fail block|warn"));
        }
        let vol = co.get("volatility").and_then(|v| v.as_str()).unwrap_or("state");
        if !VOLATILITY.contains(&vol) {
            return Err(format!("check {cname} bad volatility {vol}"));
        }
    }
    Ok(json!({
        "name": name, "vendor": vendor,
        "role": obj.get("role").cloned().unwrap_or(json!("router")),
        "intent_schema": Value::Object(intent_schema),
        "checks": checks,
        "contract": CONTRACT, "catalogue_version": CATALOGUE_VERSION,
        "engine_version": ENGINE_VERSION, "tier": TIER,
    }))
}
pub fn pack_hash(normalized: &Value) -> String {
    // Pins catalogue + engine/template versions (E1 churn = re-approval).
    sha256_hex(&format!("{}|{}|{}", canonical(normalized), CATALOGUE_VERSION, ENGINE_VERSION))
}
/// Resolve intent snapshot against schema; defaults visible (A5).
pub fn resolve_intent(pack: &Value, intent: &Value) -> Result<Value, String> {
    let schema = pack.get("intent_schema").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let given = intent.as_object().cloned().unwrap_or_default();
    let mut out = Map::new();
    let mut defaults_used = vec![];
    for (k, spec) in &schema {
        let kind = spec.get("type").and_then(|v| v.as_str()).unwrap_or("string");
        match given.get(k) {
            Some(v) => { validate_typed(kind, v, None)?; out.insert(k.clone(), v.clone()); }
            None => match spec.get("default") {
                Some(d) => { out.insert(k.clone(), d.clone()); defaults_used.push(k.clone()); }
                None => return Err(format!("intent {k} required, no default")),
            },
        }
    }
    for k in given.keys() {
        if !schema.contains_key(k) {
            return Err(format!("intent {k} not in pack schema"));
        }
    }
    Ok(json!({"values": Value::Object(out), "defaults_used": defaults_used}))
}
fn resolve_params(check: &Value, intent_values: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    if let Some(params) = check.get("params").and_then(|v| v.as_object()) {
        for (k, v) in params {
            if let Some(var) = v.get("intent").and_then(|x| x.as_str()) {
                out.insert(k.clone(), intent_values.get(var).cloned().ok_or(format!("intent {var} missing"))?);
            } else {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    Ok(out)
}
fn expect_value(exp: &Value, intent_values: &Map<String, Value>) -> Value {
    if let Some(var) = exp.get("value").and_then(|v| v.get("intent")).and_then(|x| x.as_str()) {
        return intent_values.get(var).cloned().unwrap_or(Value::Null);
    }
    exp.get("value").cloned().unwrap_or(Value::Null)
}

// ---------------- Engine: evaluate one check vs sample --------------------
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CheckResult {
    pub name: String,
    #[serde(default = "default_check_kind")]
    pub kind: String, // catalogue|external (M5)
    pub verdict: String, // PASS|FAIL|UNKNOWN|NOT_APPLICABLE (per-check, E4-C3)
    pub on_fail: String,
    pub command: Option<String>,
    pub catalogue_id: String,
    pub expected: Value,
    pub actual: Value,
    pub evidence_hash: String,
    pub redacted_sample: String,
    pub parsed: Option<Value>,
    pub reason: String,
}
fn default_check_kind() -> String { "catalogue".into() }
fn num(v: &Value) -> Option<f64> {
    v.as_f64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))
}
/// Compare operators on numeric/set extracted values (A4).
pub fn compare_op(op: &str, pre: &Value, post: &Value, tolerance_pct: f64, uptime_pre: Option<f64>, uptime_post: Option<f64>) -> Result<bool, String> {
    match op {
        "same_as_pre" | "count_same_as_pre" => Ok(canonical(pre) == canonical(post)),
        "gte_pre" => Ok(num(post).ok_or("post not numeric")? >= num(pre).ok_or("pre not numeric")?),
        "within_pct_pre" => {
            let (a, b) = (num(pre).ok_or("pre num")?, num(post).ok_or("post num")?);
            if a == 0.0 { return Ok(b == 0.0); }
            Ok(((b - a).abs() / a.abs()) * 100.0 <= tolerance_pct)
        }
        "no_new_since_pre" => {
            let pre_set: Vec<String> = pre.as_array().map(|a| a.iter().map(canonical).collect()).unwrap_or_default();
            let post_set: Vec<String> = post.as_array().map(|a| a.iter().map(canonical).collect()).unwrap_or_default();
            Ok(post_set.iter().all(|x| pre_set.contains(x)))
        }
        "traffic_counter_increasing" | "error_counter_not_increasing" => {
            let (a, b) = (num(pre).ok_or("pre num")?, num(post).ok_or("post num")?);
            // Counter reset/wrap detection via uptime (A4): reboot zeroes.
            let reset = matches!((uptime_pre, uptime_post), (Some(u1), Some(u2)) if u2 < u1) || b < a;
            if reset {
                // After reset, delta unknown: traffic must have moved since
                // boot (b>0); errors must be within tolerance of zero base.
                return Ok(if op == "traffic_counter_increasing" { b > 0.0 } else { b <= tolerance_pct });
            }
            Ok(if op == "traffic_counter_increasing" { b > a } else { (b - a) <= tolerance_pct })
        }
        _ => Err(format!("unknown compare op {op}")),
    }
}
/// Evaluate check. `sample`/`pre_sample` are raw fixture outputs; redacted
/// in memory before anything is returned for persistence (A2).
pub fn evaluate_check(check: &Value, intent_values: &Map<String, Value>, sample: Option<&str>, pre_sample: Option<&str>, selector: Option<&Value>, now: i64) -> CheckResult {
    let name = check.get("name").and_then(|v| v.as_str()).unwrap_or("?").to_string();
    let on_fail = check.get("on_fail").and_then(|v| v.as_str()).unwrap_or("block").to_string();
    let cat_id = check.get("catalogue_id").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let check_kind = check.get("kind").and_then(|v| v.as_str()).unwrap_or("catalogue").to_string();
    let base = |verdict: &str, reason: &str, cmd: Option<String>, actual: Value, parsed: Option<Value>, red: String| CheckResult {
        name: name.clone(), kind: check_kind.clone(), verdict: verdict.into(), on_fail: on_fail.clone(),
        command: cmd, catalogue_id: cat_id.clone(),
        expected: check.get("expect").cloned().unwrap_or(Value::Null),
        actual, evidence_hash: evidence_hash(&red), redacted_sample: red, parsed,
        reason: reason.into(),
    };
    // Selector / N/A with freshness (A3, E4-C2)
    if let Some(sel) = selector {
        let applicable = sel.get("applicable").and_then(|v| v.as_bool()).unwrap_or(true);
        if !applicable {
            let ts = sel.get("source_ts").and_then(|v| v.as_i64());
            let fresh = ts.map(|t| now - t <= FRESHNESS_TTL_SECS && now >= t).unwrap_or(false);
            if !fresh {
                return base("UNKNOWN", "N/A justification stale/absent source", None, json!({"selector": sel}), None, String::new());
            }
            return base("NOT_APPLICABLE", sel.get("reason").and_then(|v| v.as_str()).unwrap_or("not configured"), None, json!({"selector": sel}), None, String::new());
        }
    }
    if check.get("kind").and_then(|v| v.as_str()) == Some("external") {
        // M5: sample is the ForgeProbe verdict document injected by
        // the runner (live fetch or fixture). Missing/down = UNKNOWN.
        let ext = check.get("external").cloned().unwrap_or(json!({}));
        let probe_kind = ext.get("probe_kind").and_then(|v| v.as_str())
            .and_then(m5::normalize_probe_kind).unwrap_or("icmp");
        let mut r = match sample {
            None => base("UNKNOWN", "forgeprobe external verdict unavailable (down/unconfigured/no sample)",
                         None, json!({"source": "forgeprobe", "probe_kind": probe_kind,
                                      "external": ext}), None, String::new()),
            Some(text) => {
                let doc: Value = serde_json::from_str(text)
                    .unwrap_or_else(|_| json!({"status": text.trim()}));
                let status = doc.get("status").and_then(|v| v.as_str()).unwrap_or("UNKNOWN");
                let verdict = match status {
                    "OK" | "PASS" => "PASS",
                    "PROBLEM" | "FAIL" => "FAIL",
                    _ => "UNKNOWN",
                };
                let reason = doc.get("reason").and_then(|v| v.as_str())
                    .unwrap_or("forgeprobe external verdict").to_string();
                let actual = doc.get("actual").cloned().unwrap_or_else(|| json!({
                    "source": "forgeprobe", "probe_kind": probe_kind, "status": status,
                    "external": ext}));
                base(verdict, &reason, None, actual, None, redact(text))
            }
        };
        r.catalogue_id = format!("external:forgeprobe:{probe_kind}");
        r.expected = json!({"op": "external_ok", "probe_kind": probe_kind,
                            "external": ext,
                            "note": "ForgeProbe owns the ping/DNS/HTTP/port test and notification; ForgeWitness consumes the verdict"});
        return r;
    }
    let entry = match catalogue_entry(&cat_id) {
        Some(e) => e,
        None => return base("UNKNOWN", "unknown catalogue id", None, Value::Null, None, String::new()),
    };
    let params = match resolve_params(check, intent_values) {
        Ok(p) => p,
        Err(e) => return base("UNKNOWN", &e, None, Value::Null, None, String::new()),
    };
    let cmd = match expand_command(&entry, &params) {
        Ok(c) => c,
        Err(e) => return base("UNKNOWN", &e, None, Value::Null, None, String::new()),
    };
    let raw = match sample {
        Some(s) if s.len() <= MAX_SAMPLE_BYTES => s,
        Some(_) => return base("UNKNOWN", "sample too large", Some(cmd), Value::Null, None, String::new()),
        None => return base("UNKNOWN", "no sample/collection (fixture)", Some(cmd), Value::Null, None, String::new()),
    };
    let red = redact(raw);
    let exp = check.get("expect").cloned().unwrap_or(json!({}));
    let op = exp.get("op").and_then(|v| v.as_str()).unwrap_or("");
    let want = expect_value(&exp, intent_values);
    let mode = check.get("parse").and_then(|v| v.as_str()).unwrap_or("raw");
    // Compare ops need pre sample; extract numeric/set from parsed or raw.
    let extract = |text: &str, check: &Value| -> Result<Value, String> {
        if mode == "textfsm" {
            let rows = parse_for_check(check, &entry, text)?;
            let field = exp.get("field").and_then(|v| v.as_str());
            match field {
                Some(f) => Ok(json!(rows.iter().filter_map(|r| r.get(f).cloned()).collect::<Vec<_>>())),
                None => Ok(json!(rows.len())),
            }
        } else if let Some(re_pat) = exp.get("extract_regex").and_then(|v| v.as_str()) {
            let re = Regex::new(re_pat).map_err(|e| e.to_string())?;
            let cap = re.captures(text).and_then(|c| c.get(1)).map(|m| m.as_str().to_string())
                .ok_or("extract_regex no match")?;
            Ok(json!(cap.parse::<f64>().map(|n| json!(n)).unwrap_or(json!(cap))))
        } else {
            Ok(json!(text.trim()))
        }
    };
    if COMPARE_OPS.contains(&op) {
        let pre_raw = match pre_sample {
            Some(s) => redact(s),
            None => return base("UNKNOWN", "compare op needs pre sample", Some(cmd), Value::Null, None, red),
        };
        let tol = exp.get("tolerance").and_then(|v| v.as_f64()).unwrap_or(0.0);
        let up = |k: &str| exp.get(k).and_then(|v| v.as_f64());
        return match (extract(&pre_raw, check), extract(&red, check)) {
            (Ok(pre_v), Ok(post_v)) => {
                // scalarize single-element arrays for numeric compare
                let scalar = |v: &Value| -> Value {
                    match v.as_array() {
                        Some(a) if a.len() == 1 && op != "no_new_since_pre" && op != "same_as_pre" => a[0].clone(),
                        _ => v.clone(),
                    }
                };
                match compare_op(op, &scalar(&pre_v), &scalar(&post_v), tol, up("uptime_pre"), up("uptime_post")) {
                    Ok(true) => base("PASS", "compare ok", Some(cmd), json!({"pre": pre_v, "post": post_v}), None, red),
                    Ok(false) => base("FAIL", "compare failed", Some(cmd), json!({"pre": pre_v, "post": post_v}), None, red),
                    Err(e) => base("UNKNOWN", &e, Some(cmd), json!({"pre": pre_v, "post": post_v}), None, red),
                }
            }
            (Err(e), _) | (_, Err(e)) => base("UNKNOWN", &format!("parse/extract: {e}"), Some(cmd), Value::Null, None, red),
        };
    }
    if mode == "raw" {
        let want_s = want.as_str().map(|s| s.to_string()).unwrap_or_else(|| want.to_string());
        let (pass, actual) = match op {
            "contains" => (red.contains(&want_s), json!(red.contains(&want_s))),
            "not_contains" => (!red.contains(&want_s), json!(!red.contains(&want_s))),
            "regex" => {
                let re = Regex::new(&want_s).unwrap();
                (re.is_match(&red), json!(re.is_match(&red)))
            }
            _ => return base("UNKNOWN", "bad raw op", Some(cmd), Value::Null, None, red),
        };
        return base(if pass { "PASS" } else { "FAIL" }, "raw expectation", Some(cmd), actual, None, red);
    }
    // textfsm
    match parse_for_check(check, &entry, &red) {
        Err(e) => base("UNKNOWN", &format!("textfsm parse: {e}"), Some(cmd), Value::Null, None, red),
        Ok(rows) => {
            let parsed = json!(rows);
            let field = exp.get("field").and_then(|v| v.as_str()).unwrap_or("");
            let vals: Vec<Value> = rows.iter().filter_map(|r| r.get(field).cloned()).collect();
            let pass = match op {
                "row_exists" => !rows.is_empty(),
                "row_not_exists" => rows.is_empty(),
                "row_count_gte" => (rows.len() as f64) >= num(&want).unwrap_or(0.0),
                "row_count_eq" => (rows.len() as f64) == num(&want).unwrap_or(-1.0),
                "field_eq" => vals.iter().any(|v| canonical(v) == canonical(&want) || v.as_str() == want.as_str()),
                "field_ne" => !vals.is_empty() && vals.iter().all(|v| v.as_str() != want.as_str()),
                "field_contains" => vals.iter().any(|v| v.as_str().map(|s| s.contains(want.as_str().unwrap_or(""))).unwrap_or(false)),
                "field_gte" => vals.iter().filter_map(num).any(|n| n >= num(&want).unwrap_or(f64::MAX)),
                "field_lte" => vals.iter().filter_map(num).any(|n| n <= num(&want).unwrap_or(f64::MIN)),
                _ => return base("UNKNOWN", "bad textfsm op", Some(cmd), Value::Null, Some(parsed), red),
            };
            base(if pass { "PASS" } else { "FAIL" }, "textfsm expectation", Some(cmd),
                 json!({"rows": rows.len(), "field_values": vals}), Some(parsed), red)
        }
    }
}
fn parse_for_check(check: &Value, entry: &CatalogueEntry, text: &str) -> Result<Vec<BTreeMap<String, Value>>, String> {
    let tpl_ref = check.get("template").and_then(|v| v.as_str()).or(entry.parser.as_deref())
        .ok_or("no template")?;
    let tpl = if tpl_ref.contains('\n') { tpl_ref.to_string() }
              else { textfsm::builtin_template(tpl_ref).ok_or("unknown builtin template")?.to_string() };
    textfsm::parse(&tpl, text)
}

// ---------------- Verdict algebra + gates (A3/E1/E4) ----------------------
pub fn overall_verdict(results: &[CheckResult]) -> String {
    let applicable: Vec<&CheckResult> = results.iter().filter(|r| r.verdict != "NOT_APPLICABLE").collect();
    if applicable.is_empty() {
        return "UNKNOWN".into(); // E4-C1 vacuous PASS prohibited
    }
    if applicable.iter().any(|r| r.verdict == "FAIL" && r.on_fail == "block") {
        return "FAIL".into();
    }
    if applicable.iter().any(|r| r.verdict == "UNKNOWN") {
        return "UNKNOWN".into();
    }
    if applicable.iter().any(|r| r.verdict == "FAIL" && r.on_fail == "warn") {
        return "PASS_WITH_WARNINGS".into();
    }
    "PASS".into()
}
/// Gate predicate: submit (pre) and complete (post) share E1 semantics.
pub fn gate_allows(overall: &str, ack: bool) -> bool {
    match overall {
        "PASS" => true,
        "PASS_WITH_WARNINGS" => ack, // audited ack required, never silent PASS
        _ => false,
    }
}
/// Full E1 gate decision for adapter use (M4). PASS allows;
/// PASS_WITH_WARNINGS allows only with an audited acknowledgement by
/// a human operator/admin (bound to ForgeCTM approval/SoD roles) —
/// the adapter machine actor can evaluate but can never ack itself;
/// FAIL/UNKNOWN (incl. adapter down/timeout mapped to UNKNOWN by the
/// caller) never allow, and complete-action failure only *offers*
/// rollback, never triggers it.
pub fn gate_decision(overall: &str, action: &str, ack: bool) -> Value {
    let allowed = gate_allows(overall, ack);
    json!({
        "contract": CONTRACT, "action": action, "overall": overall,
        "allowed": allowed, "ack": ack,
        "requires_ack": overall == "PASS_WITH_WARNINGS" && !ack,
        "ack_actor_role": "operator|admin (ForgeCTM approver/admin, SoD); adapter actor cannot ack",
        "rollback_offered": !allowed && action == "complete",
        "auto_rollback": false, "auto_ticket": false,
        "reason": match (overall, allowed) {
            ("PASS", _) => "PASS: gate open",
            ("PASS_WITH_WARNINGS", true) => "PASS_WITH_WARNINGS with audited acknowledgement: gate open",
            ("PASS_WITH_WARNINGS", false) => "PASS_WITH_WARNINGS: audited acknowledgement required, never silent PASS",
            ("FAIL", _) => "FAIL: gate closed",
            _ => "UNKNOWN: gate closed (adapter down/timeout/stale also map here; no silent fallback)",
        },
    })
}
/// Adapter actor scoping matrix (M4, plan A6/E1). The scoped service
/// actor ForgeCTM uses may create/read runs and evaluate gates
/// without ack; it can never publish packs, read raw evidence,
/// enroll host keys, write devices, or ack warnings.
pub fn adapter_actor_allowed(action: &str) -> bool {
    matches!(action,
        "read" | "run_create" | "collection_create" | "gate_evaluate" | "evidence_refs")
}
/// Deterministic idempotency key for adapter pre/post submission:
/// a retry of the same pinned plan/stage/device replays the stored
/// run instead of re-hitting the device.
pub fn adapter_idempotency_key(correlation: &str, stage: &str, device: &str,
                               pack_hash: &str, intent_hash: &str) -> String {
    format!("adapter-{}", &sha256_hex(&format!(
        "{correlation}|{stage}|{device}|{pack_hash}|{intent_hash}"))[..32])
}
/// Evidence by reference only: links carry no credentials and no raw
/// evidence; ForgeWitness stays the evidence owner.
pub fn evidence_ref(run_id: &str) -> Value {
    json!({"run_id": run_id,
           "evidence_url": format!("/api/check-runs/{run_id}/evidence"),
           "compare_url": format!("/api/check-runs/{run_id}/compare"),
           "run_url": format!("/api/check-runs/{run_id}"),
           "raw_evidence_included": false,
           "note": "reference only; authenticate to ForgeWitness to view redacted evidence"})
}
pub fn counts(results: &[CheckResult]) -> Value {
    let mut m = BTreeMap::new();
    for r in results { *m.entry(r.verdict.clone()).or_insert(0) += 1; }
    json!({"total": results.len(), "by_verdict": m,
           "applicable": results.iter().filter(|r| r.verdict != "NOT_APPLICABLE").count()})
}
/// Approval pin structure (A5) + P1 annotations.
pub fn approval_pin(pack_id: &str, pack_hash: &str, intent: &Value, pre_run_id: Option<&str>, device: &str, correlation: Option<&str>) -> Value {
    approval_pin_versioned(pack_id, None, pack_hash, intent, pre_run_id, device, correlation)
}
/// M4 additive: pin also carries pack_version (forgecheck/1 unchanged
/// otherwise; old pins without it remain readable).
pub fn approval_pin_versioned(pack_id: &str, pack_version: Option<i64>, pack_hash: &str, intent: &Value, pre_run_id: Option<&str>, device: &str, correlation: Option<&str>) -> Value {
    json!({
        "contract": CONTRACT, "pack_id": pack_id, "pack_version": pack_version, "pack_hash": pack_hash,
        "intent_snapshot": intent, "intent_hash": sha256_hex(&canonical(intent)),
        "pre_run_id": pre_run_id, "pre_run_ttl_secs": PRE_RUN_TTL_SECS,
        "freshness_ttl_secs": FRESHNESS_TTL_SECS,
        "device": device, "correlation": correlation,
        "catalogue_version": CATALOGUE_VERSION, "engine_version": ENGINE_VERSION,
        "zero_applicable_declaration": Value::Null, // approval-level exception only (P1-b); run verdict stays UNKNOWN
        "warning_ack_actor_role": "operator|admin bound to ForgeCTM approval/SoD roles (M1 freeze)",
    })
}
// ---------------- Snapshot compare: Pre | Expected | Post (M2) -------------
/// Transition verdict for one check between pre and post snapshots.
/// Applicable-in-pre but N/A-in-post = FAIL (service vanished, E1),
/// never silent N/A. Both N/A = NOT_APPLICABLE. Post UNKNOWN = UNKNOWN
/// unless post is a blocking FAIL (handled by overall algebra).
pub fn transition_verdict(pre: Option<&str>, post: Option<&str>) -> &'static str {
    match (pre, post) {
        (Some("NOT_APPLICABLE"), Some("NOT_APPLICABLE")) => "NOT_APPLICABLE",
        (Some("PASS") | Some("FAIL") | Some("UNKNOWN"), Some("NOT_APPLICABLE")) => "FAIL",
        (_, Some("PASS")) => "PASS",
        (_, Some("FAIL")) => "FAIL",
        (_, Some("UNKNOWN")) => "UNKNOWN",
        (_, Some("NOT_APPLICABLE")) => "NOT_APPLICABLE", // no pre baseline
        _ => "UNKNOWN", // missing in post snapshot
    }
}
/// Build Pre|Expected|Post rows from two runs' result arrays
/// (each result: name/verdict/on_fail/expected/actual/evidence_hash).
pub fn compare_snapshots(pre_results: &[Value], post_results: &[Value]) -> Vec<Value> {
    let mut names: Vec<String> = Vec::new();
    for r in pre_results.iter().chain(post_results.iter()) {
        if let Some(n) = r.get("name").and_then(|v| v.as_str()) {
            if !names.contains(&n.to_string()) { names.push(n.to_string()); }
        }
    }
    names.iter().map(|name| {
        let pre = pre_results.iter().find(|r| r.get("name").and_then(|v| v.as_str()) == Some(name));
        let post = post_results.iter().find(|r| r.get("name").and_then(|v| v.as_str()) == Some(name));
        let cell = |r: Option<&Value>| match r {
            Some(r) => json!({"verdict": r.get("verdict").cloned().unwrap_or(Value::Null),
                              "actual": r.get("actual").cloned().unwrap_or(Value::Null),
                              "evidence_hash": r.get("evidence_hash").cloned().unwrap_or(Value::Null)}),
            None => Value::Null,
        };
        json!({
            "check": name,
            "pre": cell(pre),
            "expected": post.and_then(|r| r.get("expected").cloned())
                .or_else(|| pre.and_then(|r| r.get("expected").cloned()))
                .unwrap_or(Value::Null),
            "post": cell(post),
            "on_fail": post.and_then(|r| r.get("on_fail").cloned()).unwrap_or(json!("block")),
            "transition": transition_verdict(
                pre.and_then(|r| r.get("verdict").and_then(|v| v.as_str())),
                post.and_then(|r| r.get("verdict").and_then(|v| v.as_str()))),
        })
    }).collect()
}
/// Overall verdict over compare rows (same algebra as runs, E1/E4).
pub fn compare_overall(rows: &[Value]) -> String {
    let results: Vec<CheckResult> = rows.iter().map(|r| CheckResult {
        name: r["check"].as_str().unwrap_or("").into(), kind: "catalogue".into(),
        verdict: r["transition"].as_str().unwrap_or("UNKNOWN").into(),
        on_fail: r["on_fail"].as_str().unwrap_or("block").into(),
        command: None, catalogue_id: String::new(),
        expected: Value::Null, actual: Value::Null,
        evidence_hash: String::new(), redacted_sample: String::new(),
        parsed: None, reason: String::new(),
    }).collect();
    overall_verdict(&results)
}

// ---------------- YAML pack authoring (M3, plan 4 YAML/API parity) -------
pub const MAX_YAML_BYTES: usize = 262_144;
/// Parse a YAML pack document into the same JSON pack model. Uses
/// yaml_serde (serde_yaml maintained fork, present in the local
/// registry); the result still goes through validate_pack, so YAML
/// cannot smuggle free-form commands or secret-deny catalogue ids.
pub fn pack_from_yaml(text: &str) -> Result<Value, String> {
    if text.len() > MAX_YAML_BYTES {
        return Err("yaml pack too large".into());
    }
    let v: Value = yaml_serde::from_str(text)
        .map_err(|e| format!("yaml parse: {e}"))?;
    if !v.is_object() {
        return Err("yaml pack must be a mapping".into());
    }
    Ok(v)
}
pub fn pack_to_yaml(pack: &Value) -> Result<String, String> {
    yaml_serde::to_string(pack).map_err(|e| format!("yaml emit: {e}"))
}

pub fn openapi() -> Value {
    let paths = [
        ("get", "/api/health"), ("post", "/api/login"), ("get", "/api/catalogue"),
        ("get", "/api/packs"), ("post", "/api/packs"), ("get", "/api/packs/{id}"),
        ("post", "/api/packs/validate"), ("post", "/api/packs/test-sample"),
        ("get", "/api/packs/seeded"), ("post", "/api/packs/seeded/{vendor}"),
        ("post", "/api/packs/import-yaml"), ("post", "/api/packs/validate-yaml"),
        ("get", "/api/packs/{id}/export-yaml"),
        ("post", "/api/check-runs"), ("get", "/api/check-runs"), ("get", "/api/check-runs/{id}"),
        ("get", "/api/check-runs/{id}/compare"), ("get", "/api/check-runs/{id}/evidence"),
        ("post", "/api/check-runs/{id}/cancel"), ("post", "/api/check-runs/{id}/gate"),
        ("get", "/api/devices"), ("post", "/api/devices"),
        ("get", "/api/devices/{id}"), ("put", "/api/devices/{id}"),
        ("delete", "/api/devices/{id}"),
        ("post", "/api/devices/{id}/host-key/probe"),
        ("post", "/api/devices/{id}/host-key/enroll"),
        ("post", "/api/collection-runs"), ("get", "/api/collection-runs"),
        ("get", "/api/collection-runs/{id}"),
        ("post", "/api/collection-runs/{id}/cancel"),
        ("get", "/api/snapshots"), ("get", "/api/snapshots/{id}"),
        ("post", "/api/snapshots/compare"),
        ("get", "/api/credentials/state"), ("post", "/api/credentials/reset"),
        ("get", "/api/audit"), ("get", "/api/openapi.json"),
        ("get", "/api/schedules"), ("post", "/api/schedules"),
        ("get", "/api/schedules/{id}"), ("put", "/api/schedules/{id}"),
        ("delete", "/api/schedules/{id}"),
        ("post", "/api/schedules/{id}/run-now"),
        ("get", "/api/schedules/{id}/records"),
        ("post", "/api/scheduler/tick"), ("get", "/api/scheduler/status"),
        ("get", "/api/forgeprobe/config"), ("put", "/api/forgeprobe/config"),
        ("post", "/api/forgeprobe/test"),
        ("post", "/api/check-runs/{id}/soak"), ("get", "/api/check-runs/{id}/soak"),
        ("get", "/api/soaks/{id}"),
        ("post", "/api/admin/purge"), ("post", "/api/admin/backup"),
    ];
    let mut p = Map::new();
    for (m, path) in paths {
        p.entry(path.to_string()).or_insert_with(|| json!({}))
            .as_object_mut().unwrap()
            .insert(m.into(), json!({"summary": format!("{m} {path}"), "responses": {"200": {"description": "ok"}}}));
    }
    json!({"openapi": "3.0.0",
        "info": {"title": "ForgeWitness", "version": VERSION,
                 "description": "contract forgecheck/1 (name-independent, additive only), tier=fake-ssh, M5 scheduled deep checks (records not alerts) + ForgeProbe external tests + upgrade soak + retention/backup, mock/fixture/fake-ssh proven, live ForgeCTM smoke fixture-tier, no real device verified"},
        "paths": Value::Object(p)})
}
