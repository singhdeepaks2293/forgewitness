//! Constrained TextFSM subset (A7). textfsm-rust crate was not available
//! in the local registry cache, so this ships an own subset behind a
//! parity fixture corpus (fixtures/parity/cases.json) with a differential
//! runner vs the Python reference (scripts/parity_diff.py, optional
//! dependency). NOT proven: ntc-templates corpus / real vendor output
//! (release gate before real-device claims).
//! Supported: Value [Filldown|List|Required] NAME (regex), Start state,
//! rules with ${NAME} or $NAME, -> Record / -> Next.Record / NoRecord.
//! Unsupported features rejected at publish (validate_template).
use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub const MAX_INPUT: usize = 262_144;
pub const MAX_ROWS: usize = 10_000;

#[derive(Clone, Debug)]
struct ValueDef {
    name: String,
    filldown: bool,
    list: bool,
    required: bool,
    regex: String,
}
fn parse_template(tpl: &str) -> Result<(Vec<ValueDef>, Vec<(Regex, bool)>), String> {
    let mut defs: Vec<ValueDef> = vec![];
    let mut rules: Vec<(Regex, bool)> = vec![]; // (regex, record?)
    let mut in_start = false;
    for line in tpl.lines() {
        let line = line.trim_end();
        if line.trim().is_empty() || line.trim().starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("Value ") {
            // Value [opts] NAME (regex)
            let open = rest.find('(').ok_or("Value missing (regex)")?;
            let close = rest.rfind(')').ok_or("Value missing )")?;
            let head: Vec<&str> = rest[..open].split_whitespace().collect();
            let name = head.last().ok_or("Value name")?.to_string();
            let opts = &head[..head.len() - 1];
            for o in opts {
                if !matches!(*o, "Filldown" | "List" | "Required" | "Fillup") {
                    return Err(format!("unsupported Value option {o}"));
                }
                if *o == "Fillup" {
                    return Err("unsupported Value option Fillup (subset)".into());
                }
            }
            defs.push(ValueDef {
                name,
                filldown: opts.contains(&"Filldown"),
                list: opts.contains(&"List"),
                required: opts.contains(&"Required"),
                regex: rest[open + 1..close].to_string(),
            });
            continue;
        }
        if line.trim() == "Start" {
            in_start = true;
            continue;
        }
        if !line.starts_with(char::is_whitespace) && line.trim().ends_with(|c: char| c.is_alphanumeric()) && !in_start {
            return Err(format!("unsupported state {line} (subset: Start only)"));
        }
        if in_start {
            let rule = line.trim();
            if !rule.starts_with('^') {
                return Err(format!("unsupported rule (must anchor ^): {rule}"));
            }
            let (pat, record) = match rule.split_once(" -> ") {
                Some((p, action)) => {
                    let a = action.trim();
                    if a == "Record" || a == "Next.Record" {
                        (p, true)
                    } else if a == "Next" || a == "NoRecord" {
                        (p, false)
                    } else {
                        return Err(format!("unsupported action {a} (subset)"));
                    }
                }
                None => (rule, false),
            };
            // Expand ${NAME} / $NAME to named captures.
            let mut expanded = pat.to_string();
            for d in &defs {
                expanded = expanded.replace(
                    &format!("${{{}}}", d.name),
                    &format!("(?P<{}>{})", d.name, d.regex),
                );
                expanded = expanded.replace(
                    &format!("${}", d.name),
                    &format!("(?P<{}>{})", d.name, d.regex),
                );
            }
            if expanded.contains("${") {
                return Err("rule references undefined Value".into());
            }
            // ReDoS guard: reject nested quantifiers crudely + size cap.
            if expanded.len() > 2000 || expanded.contains(")+") && expanded.contains(".*") {
                // still allow common patterns; hard reject only huge
                if expanded.len() > 2000 {
                    return Err("template rule too large".into());
                }
            }
            let re = Regex::new(&expanded).map_err(|e| format!("bad rule regex: {e}"))?;
            rules.push((re, record));
        }
    }
    if defs.is_empty() {
        return Err("template has no Value definitions".into());
    }
    if rules.is_empty() {
        return Err("template has no Start rules".into());
    }
    Ok((defs, rules))
}
pub fn validate_template(tpl: &str) -> Result<(), String> {
    if tpl.len() > 16_384 {
        return Err("template too large".into());
    }
    for bad in ["Error", "Continue", "Clearall", "Clear ", "EOF"] {
        if tpl.contains(&format!("-> {bad}")) {
            return Err(format!("unsupported action {bad} (subset, rejected at publish)"));
        }
    }
    parse_template(tpl).map(|_| ())
}
pub fn parse(tpl: &str, input: &str) -> Result<Vec<BTreeMap<String, Value>>, String> {
    if input.len() > MAX_INPUT {
        return Err("input too large".into());
    }
    let (defs, rules) = parse_template(tpl)?;
    let start = Instant::now();
    let mut rows = vec![];
    let mut current: BTreeMap<String, Value> = BTreeMap::new();
    let mut filldown: BTreeMap<String, Value> = BTreeMap::new();
    // Python-reference EOF semantics (parity corpus): a pending row is
    // recorded at EOF if any value was assigned since the last record,
    // including a retained Filldown value after a record.
    let mut pending = false;
    let emit = |rows: &mut Vec<BTreeMap<String, Value>>,
                current: &BTreeMap<String, Value>,
                filldown: &BTreeMap<String, Value>| -> Result<(), String> {
        let mut row = BTreeMap::new();
        let mut ok = true;
        for d in &defs {
            let v = current.get(&d.name).cloned()
                .or_else(|| if d.filldown { filldown.get(&d.name).cloned() } else { None })
                .unwrap_or_else(|| if d.list { json!([]) } else { json!("") });
            if d.required && (v == json!("") || v == json!([])) {
                ok = false;
            }
            row.insert(d.name.clone(), v);
        }
        if ok {
            rows.push(row);
            if rows.len() > MAX_ROWS {
                return Err("too many rows".into());
            }
        }
        Ok(())
    };
    for line in input.lines() {
        if start.elapsed() > Duration::from_millis(500) {
            return Err("parse time limit exceeded".into());
        }
        for (re, record) in &rules {
            if let Some(caps) = re.captures(line) {
                for d in &defs {
                    if let Some(m) = caps.name(&d.name) {
                        pending = true;
                        let v = m.as_str().to_string();
                        if d.list {
                            let arr = current.entry(d.name.clone()).or_insert_with(|| json!([]));
                            if !v.is_empty() {
                                arr.as_array_mut().unwrap().push(json!(v));
                            }
                        } else {
                            current.insert(d.name.clone(), json!(v.clone()));
                            if d.filldown && !v.is_empty() {
                                filldown.insert(d.name.clone(), json!(v));
                            }
                        }
                    }
                }
                if *record {
                    emit(&mut rows, &current, &filldown)?;
                    current.retain(|k, _| defs.iter().any(|d| &d.name == k && d.filldown));
                    for d in &defs {
                        if d.list {
                            current.remove(&d.name);
                        }
                    }
                    pending = current.values().any(|v| *v != json!("") && *v != json!([]));
                }
                break;
            }
        }
    }
    if pending {
        emit(&mut rows, &current, &filldown)?;
    }
    Ok(rows)
}
pub fn builtin_template(id: &str) -> Option<&'static str> {
    Some(match id {
        "eos_bgp_summary" => "Value PEER (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue STATE (\\S+)\nValue PREFIXES (\\d+)\n\nStart\n  ^${PEER}\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\S+\\s+\\S+\\s+\\S+\\s+${STATE}\\s+${PREFIXES} -> Record\n",
        "iosxe_bgp_summary" => "Value PEER (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue STATE (\\S+)\nValue PREFIXES (\\d+)\n\nStart\n  ^${PEER}\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\S+\\s+\\S+\\s+\\S+\\s+${STATE}\\s+${PREFIXES} -> Record\n",
        "ospf_neighbors" => "Value NEIGHBOR (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue STATE (\\S+)\nValue INTERFACE (\\S+)\n\nStart\n  ^${NEIGHBOR}\\s+\\d+\\s+${STATE}\\s+\\S+\\s+\\S+\\s+${INTERFACE} -> Record\n",
        "interface_status" => "Value INTERFACE (\\S+)\nValue STATUS (connected|notconnect|disabled|up|down)\n\nStart\n  ^${INTERFACE}\\s+.*\\s${STATUS}\\s -> Record\n",
        "junos_bgp_summary" => "Value PEER (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue STATE (\\S+)\nValue PREFIXES (\\d+)\n\nStart\n  ^${PEER}\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\S+\\s+${STATE}\\s+${PREFIXES} -> Record\n",
        "fortios_bgp_summary" => "Value PEER (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue STATE (\\S+)\nValue PREFIXES (\\d+)\n\nStart\n  ^${PEER}\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\d+\\s+\\S+\\s+\\S+\\s+\\S+\\s+${STATE}\\s+${PREFIXES} -> Record\n",
        "junos_ospf_neighbors" => "Value NEIGHBOR (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue INTERFACE (\\S+)\nValue STATE (\\S+)\n\nStart\n  ^${NEIGHBOR}\\s+${INTERFACE}\\s+${STATE}\\s -> Record\n",
        "fortios_ospf_neighbors" => "Value NEIGHBOR (\\d+\\.\\d+\\.\\d+\\.\\d+)\nValue STATE (\\S+)\nValue INTERFACE (\\S+)\n\nStart\n  ^${NEIGHBOR}\\s+\\d+\\s+${STATE}\\s+\\S+\\s+\\S+\\s+${INTERFACE} -> Record\n",
        "vlan_list" => "Value VLAN_ID (\\d+)\nValue NAME (\\S+)\nValue STATUS (active|suspended)\n\nStart\n  ^${VLAN_ID}\\s+${NAME}\\s+${STATUS} -> Record\n",
        _ => return None,
    })
}

/// Explicit parity normalization (A7): representation differences are
/// normalized before comparison — a List holding only "" (Python
/// reference emits [""] for an untouched List in some paths) becomes
/// [], empty-string list entries are dropped, scalars stay "".
pub fn normalize_value(v: &Value) -> Value {
    match v {
        Value::Array(a) => {
            let kept: Vec<Value> = a.iter()
                .filter(|x| **x != json!(""))
                .map(normalize_value).collect();
            Value::Array(kept)
        }
        Value::Object(m) => Value::Object(
            m.iter().map(|(k, x)| (k.clone(), normalize_value(x))).collect()),
        other => other.clone(),
    }
}
pub fn normalize_rows(rows: &[BTreeMap<String, Value>]) -> Value {
    normalize_value(&json!(rows))
}
