#!/usr/bin/env python3
"""ForgeWitness M3 E2E: seeded whole-router packs (EOS/IOS-XE/Junos/
FortiOS), selector NOT APPLICABLE + applicable->N/A compare FAIL,
healthy PASS / degraded FAIL via fake-SSH collection, pagination
session-setup in argv+audit, YAML import/export round-trip, GUI
catalogue picker. Both serve and --no-ui. Fake-SSH only
(scripts/fake_ssh.py + fixtures/whole-router/); no real device.
"""
import base64, hashlib, json, os, pathlib, secrets, subprocess, sys, tempfile, time
import urllib.request, urllib.error

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = ROOT / "target/debug/forgewitness"
PASS = FAIL = 0
def check(name, cond, extra=""):
    global PASS, FAIL
    if cond: PASS += 1; print(f"PASS {name}")
    else: FAIL += 1; print(f"FAIL {name} {extra}")

def req(port, method, path, token=None, body=None, raw=False):
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(r, timeout=60) as resp:
            data = resp.read()
            return resp.status, data.decode() if raw else json.loads(data or b"{}")
    except urllib.error.HTTPError as e:
        data = e.read()
        if raw: return e.code, data.decode(errors="ignore")
        try: return e.code, json.loads(data or b"{}")
        except Exception: return e.code, {"raw": data.decode(errors="ignore")}

BLOB = base64.b64encode(b"fake-host-key-blob-eos-1").decode()
def fingerprint(blob_b64):
    digest = hashlib.sha256(base64.b64decode(blob_b64)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")

def fixture(vendor, kind):
    doc = json.loads((ROOT / f"fixtures/whole-router/{vendor}-{kind}.json").read_text())
    return doc["outputs"]

def write_scenario(path, vendor, degraded=False):
    outputs = fixture(vendor, "healthy")
    if degraded: outputs.update(fixture(vendor, "degraded"))
    path.write_text(json.dumps({"host_key_blob_b64": BLOB, "auth_fail": False,
                                "delay_secs": 0, "outputs": outputs}))

def run_mode(port, no_ui, tmp):
    users = tmp / f"users{port}.json"; dbdir = tmp / f"db{port}"; dbdir.mkdir()
    db = dbdir / "fw.db"
    scen = tmp / f"scenario{port}.json"; log = tmp / f"sshlog{port}.log"
    write_scenario(scen, "eos")
    toks = {r: secrets.token_hex(16) for r in ["admin", "operator", "viewer", "adapter"]}
    cred_value = json.dumps({"username": "netops", "pass" + "word": "fake-cred-pass-9f3"})
    env = dict(os.environ,
               FORGEWITNESS_EVIDENCE_KEY=secrets.token_hex(32),
               FORGEWITNESS_SSH_BIN=str(ROOT / "scripts/fake_ssh.py"),
               FORGEWITNESS_SSH_KEYSCAN_BIN=str(ROOT / "scripts/fake_ssh_keyscan.py"),
               FORGEWITNESS_FAKE_SSH_SCENARIO=str(scen),
               FORGEWITNESS_FAKE_SSH_LOG=str(log),
               FW_DEVICE_CRED=cred_value)
    for role, tok in toks.items():
        subprocess.run([str(BIN), "user-add", "--users", str(users), "--name", role,
                        "--role", role, "--token-env", "FA_TOK"],
                       env=dict(env, FA_TOK=tok), check=True, capture_output=True)
    args = [str(BIN), "serve", "--bind", f"127.0.0.1:{port}",
            "--users", str(users), "--db", str(db)]
    if no_ui: args.append("--no-ui")
    proc = subprocess.Popen(args, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    op, vw, adm = toks["operator"], toks["viewer"], toks["admin"]
    try:
        for _ in range(50):
            try:
                s, v = req(port, "GET", "/api/health"); break
            except Exception: time.sleep(0.1)
        check(f"{port} health 0.5.0 catalogue 91",
              s == 200 and v["version"] == "0.5.0" and v["catalogue_entries"] == 91
              and v["vendors"] == ["eos", "iosxe", "junos", "fortios"], str(v))
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                html = r.read().decode()
            check(f"{port} gui seeded+yaml+picker",
                  (not no_ui) and "Seeded whole-router" in html
                  and "YAML pack import" in html and "catalogue picker" in html
                  and "no free-form command" in html)
        except urllib.error.HTTPError as e:
            check(f"{port} gui seeded+yaml+picker", no_ui and e.code == 404)
        s, v = req(port, "GET", "/api/openapi.json", vw)
        check(f"{port} openapi m3 paths", s == 200
              and "/api/packs/seeded/{vendor}" in v["paths"]
              and "/api/packs/import-yaml" in v["paths"]
              and "/api/packs/{id}/export-yaml" in v["paths"])
        s, v = req(port, "GET", "/api/catalogue", vw)
        vendors = {e["vendor"] for e in v["entries"]}
        denied = [e for e in v["entries"] if e["secret_class"] == "secret-deny"]
        check(f"{port} catalogue 91 four vendors secret-deny",
              len(v["entries"]) == 91 and vendors == {"eos", "iosxe", "junos", "fortios"}
              and len(denied) == 4)
        setups = {e["vendor"]: e["pagination_exception"] for e in v["entries"]}
        check(f"{port} pagination session-setup per vendor",
              setups["eos"] == "terminal length 0" and setups["junos"] == "set cli screen-length 0"
              and setups["fortios"] is None, str(setups))
        # seeded packs
        s, v = req(port, "GET", "/api/packs/seeded", vw)
        check(f"{port} seeded list", s == 200 and len(v["seeded_packs"]) == 4
              and all(p["checks"] == 22 for p in v["seeded_packs"]), str(v)[:200])
        s, _ = req(port, "POST", "/api/packs/seeded/eos", vw, {})
        check(f"{port} viewer cannot seed", s == 403)
        pack_ids = {}
        for vendor in ["eos", "iosxe", "junos", "fortios"]:
            s, v = req(port, "POST", f"/api/packs/seeded/{vendor}", op, {})
            check(f"{port} seed {vendor} whole-router", s == 201 and v["checks"] == 22, str(v))
            pack_ids[vendor] = v["id"]
        s, v = req(port, "POST", "/api/packs/seeded/eos", op, {})
        check(f"{port} seed idempotent", s == 200 and v["already_seeded"] is True
              and v["id"] == pack_ids["eos"])
        s, _ = req(port, "POST", "/api/packs/seeded/nxos", op, {})
        check(f"{port} seed unknown vendor 404", s == 404)
        # YAML export -> validate -> import round-trip (hash stable)
        s, yaml_text = req(port, "GET", f"/api/packs/{pack_ids['junos']}/export-yaml", op, raw=True)
        check(f"{port} yaml export", s == 200 and "whole-router-junos" in yaml_text
              and "catalogue_id: junos.bgp.summary" in yaml_text, yaml_text[:200])
        s, v = req(port, "POST", "/api/packs/validate-yaml", op, {"yaml": yaml_text})
        check(f"{port} yaml validate round-trip", s == 200 and v["valid"] is True, str(v)[:200])
        yaml_hash = v["hash"]
        s, v = req(port, "POST", "/api/packs/import-yaml", op, {"yaml": yaml_text})
        check(f"{port} yaml import hash stable", s == 201 and v["hash"] == yaml_hash, str(v))
        evil = ("name: x\nvendor: eos\nchecks:\n  - name: c\n    command: show version\n"
                "    catalogue_id: eos.version\n    parse: raw\n"
                "    expect: {op: contains, value: EOS}\n")
        s, _ = req(port, "POST", "/api/packs/import-yaml", op, {"yaml": evil})
        check(f"{port} yaml free-form command rejected", s == 400)
        denied_yaml = ("name: x\nvendor: fortios\nchecks:\n  - name: c\n"
                       "    catalogue_id: fortios.full-configuration\n    parse: raw\n"
                       "    expect: {op: contains, value: x}\n")
        s, _ = req(port, "POST", "/api/packs/import-yaml", op, {"yaml": denied_yaml})
        check(f"{port} yaml secret-deny rejected", s == 400)
        # devices + collection per vendor: healthy PASS
        run_ids = {}
        for vendor in ["eos", "junos", "fortios"]:
            write_scenario(scen, vendor)
            s, v = req(port, "POST", "/api/devices", op,
                       {"name": f"{vendor}1", "host": f"{vendor}1.example", "port": 22,
                        "vendor": vendor, "credential_ref": "env:FW_DEVICE_CRED"})
            dev_id = v["id"]
            s, v = req(port, "POST", f"/api/devices/{dev_id}/host-key/enroll", op,
                       {"fingerprint": fingerprint(BLOB), "confirm": True})
            check(f"{port} {vendor} device enrolled", s == 200
                  and v["host_key_status"] == "enrolled")
            s, v = req(port, "POST", "/api/collection-runs", op,
                       {"device_id": dev_id, "pack_id": pack_ids[vendor], "stage": "pre",
                        "intent": {}, "idempotency_key": f"m3-{port}-{vendor}-pre",
                        "wait": True})
            check(f"{port} {vendor} whole-router healthy PASS",
                  s == 201 and v["overall"] == "PASS" and v["counts"]["total"] == 22,
                  str([(r["name"], r["verdict"]) for r in v.get("results", [])
                       if r["verdict"] != "PASS"]))
            run_ids[vendor] = (dev_id, v["id"])
        # session-setup proof in fake ssh argv log (eos + junos, not fortios)
        log_text = log.read_text() if log.exists() else ""
        check(f"{port} session-setup in ssh argv",
              "terminal length 0\\nshow ip bgp summary" in log_text
              and "set cli screen-length 0\\nshow bgp summary" in log_text
              and "get router info bgp summary" in log_text)
        # selector: only bgp+interfaces configured -> rest N/A, overall PASS
        dev_id, pre_id = run_ids["eos"]
        write_scenario(scen, "eos")
        s, v = req(port, "POST", "/api/collection-runs", op,
                   {"device_id": dev_id, "pack_id": pack_ids["eos"], "stage": "health",
                    "intent": {}, "idempotency_key": f"m3-{port}-selector",
                    "configured_services": ["bgp", "interfaces"],
                    "selector_source": "e2e-inventory", "wait": True})
        na = [r for r in v["results"] if r["verdict"] == "NOT_APPLICABLE"]
        check(f"{port} selector N/A not PASS, overall PASS",
              s == 201 and v["overall"] == "PASS" and len(na) >= 10
              and v["counts"]["applicable"] == 22 - len(na), str(v["counts"]))
        # applicable pre -> N/A post (ipsec dropped) compare FAIL
        s, v = req(port, "POST", "/api/collection-runs", op,
                   {"device_id": dev_id, "pack_id": pack_ids["eos"], "stage": "post",
                    "intent": {}, "idempotency_key": f"m3-{port}-post-na",
                    "pre_run_id": pre_id,
                    "configured_services": ["interfaces", "bgp", "mpbgp", "ospf",
                                            "routing", "gre", "health", "management"],
                    "wait": True})
        post_na_id = v["id"]
        s, v = req(port, "POST", "/api/snapshots/compare", op,
                   {"pre_run_id": pre_id, "post_run_id": post_na_id})
        ipsec_row = [r for r in v["rows"] if r["check"] == "ipsec-sa-up"][0]
        check(f"{port} applicable->N/A transition FAIL",
              ipsec_row["transition"] == "FAIL" and v["compare_overall"] == "FAIL")
        # degraded FAIL
        write_scenario(scen, "eos", degraded=True)
        s, v = req(port, "POST", "/api/collection-runs", op,
                   {"device_id": dev_id, "pack_id": pack_ids["eos"], "stage": "post",
                    "intent": {}, "idempotency_key": f"m3-{port}-degraded",
                    "pre_run_id": pre_id, "wait": True})
        by_name = {r["name"]: r["verdict"] for r in v["results"]}
        check(f"{port} degraded whole-router FAIL",
              s == 201 and v["overall"] == "FAIL"
              and by_name["bgp-established"] == "FAIL"
              and by_name["ospf-neighbours-full"] == "FAIL"
              and by_name["mgmt-ntp"] == "PASS", str(by_name))
        # audit: seed/yaml/session-setup actions present
        s, v = req(port, "GET", "/api/audit", adm)
        actions = {a["action"] for a in v["audit"]}
        details = " ".join(a["detail"] for a in v["audit"])
        check(f"{port} audit seed+yaml+session-setup",
              {"pack-seed-whole-router", "pack-import-yaml", "pack-export-yaml"} <= actions
              and "session_setup=terminal length 0" in details
              and "session_setup=set cli screen-length 0" in details
              and "session_setup=none" in details, str(actions))
        blob = b"".join(f.read_bytes() for f in dbdir.iterdir())
        check(f"{port} credential value absent DB/WAL", b"fake-cred-pass-9f3" not in blob)
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except Exception: proc.kill()

def main():
    if not BIN.exists():
        print("build first: cargo build"); return 1
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        run_mode(18795, False, tmp)
        run_mode(18796, True, tmp)
    print(f"E2E M3 {PASS}/{PASS+FAIL}")
    return 0 if FAIL == 0 else 1
if __name__ == "__main__":
    sys.exit(main())
