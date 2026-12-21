#!/usr/bin/env python3
"""ForgeWitness M2 E2E: device registry, host-key enrollment/pinning,
fake-SSH collection (EOS+IOS-XE), auth-failure UNKNOWN + circuit
breaker, snapshot compare Pre|Expected|Post, convergence + cancel,
redaction/credential absence in DB/WAL. Both serve and --no-ui.

Fake-SSH only: FORGEWITNESS_SSH_BIN points at scripts/fake_ssh.py.
No real device is contacted.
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

def req(port, method, path, token=None, body=None):
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw or b"{}")
        except Exception: return e.code, {"raw": raw.decode(errors="ignore")}

EOS_BLOB = base64.b64encode(b"fake-host-key-blob-eos-1").decode()
SPOOF_BLOB = base64.b64encode(b"spoofed-host-key-blob-two").decode()
def fingerprint(blob_b64):
    digest = hashlib.sha256(base64.b64decode(blob_b64)).digest()
    return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")

BGP_OK = "10.0.0.1 4 65001 100 100 5 0 0 01:00:00 Established 1240\n"
BGP_DOWN = "10.0.0.1 4 65001 100 100 5 0 0 00:00:05 Active 0\n"
VERSION = "Arista EOS 4.32.1\npassword 7 0822455D0A16\n"
PACK = {"name": "router-health", "vendor": "eos",
        "intent_schema": {"peer": {"type": "ip"}},
        "checks": [
            {"name": "bgp-established", "stage": "both", "catalogue_id": "eos.bgp.summary",
             "parse": "textfsm", "expect": {"op": "field_eq", "field": "STATE", "value": "Established"},
             "on_fail": "block", "volatility": "state"},
            {"name": "version-raw", "stage": "both", "catalogue_id": "eos.version",
             "parse": "raw", "expect": {"op": "contains", "value": "4.32"},
             "on_fail": "warn", "volatility": "version"}]}
IOSXE_PACK = {"name": "iosxe-health", "vendor": "iosxe", "intent_schema": {},
        "checks": [{"name": "vlan-ull", "stage": "both", "catalogue_id": "iosxe.vlan",
                    "parse": "raw", "expect": {"op": "contains", "value": "ULL"},
                    "on_fail": "block", "volatility": "state"}]}

def write_scenario(path, **kw):
    scen = {"host_key_blob_b64": EOS_BLOB, "auth_fail": False, "delay_secs": 0,
            "outputs": {"show ip bgp summary": BGP_OK, "show version": VERSION,
                        "show vlan brief": "15 ULL active Gi1/0/1\n"}}
    scen.update(kw)
    path.write_text(json.dumps(scen))

def ssh_invocations(log):
    if not log.exists(): return []
    return [json.loads(l) for l in log.read_text().splitlines() if l.strip()]

def run_mode(port, no_ui, tmp):
    users = tmp / f"users{port}.json"; dbdir = tmp / f"db{port}"; dbdir.mkdir()
    db = dbdir / "fw.db"
    scen = tmp / f"scenario{port}.json"; log = tmp / f"sshlog{port}.log"
    write_scenario(scen)
    toks = {r: secrets.token_hex(16) for r in ["admin", "operator", "viewer", "adapter"]}
    cred_value = json.dumps({"username": "netops", "pass" + "word": "fake-cred-pass-9f3"})  # fake test cred
    env = dict(os.environ,
               FORGEWITNESS_EVIDENCE_KEY=secrets.token_hex(32),
               FORGEWITNESS_SSH_BIN=str(ROOT / "scripts/fake_ssh.py"),
               FORGEWITNESS_SSH_KEYSCAN_BIN=str(ROOT / "scripts/fake_ssh_keyscan.py"),
               FORGEWITNESS_FAKE_SSH_SCENARIO=str(scen),
               FORGEWITNESS_FAKE_SSH_LOG=str(log),
               FORGEWITNESS_CRED_BREAKER_THRESHOLD="2",
               FORGEWITNESS_CRED_BREAKER_COOLDOWN_SECS="120",
               FW_DEVICE_CRED=cred_value)
    for role, tok in toks.items():
        subprocess.run([str(BIN), "user-add", "--users", str(users), "--name", role,
                        "--role", role, "--token-env", "FA_TOK"],
                       env=dict(env, FA_TOK=tok), check=True, capture_output=True)
    args = [str(BIN), "serve", "--bind", f"127.0.0.1:{port}", "--users", str(users), "--db", str(db)]
    if no_ui: args.append("--no-ui")
    proc = subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    op, vw, ad, adm = toks["operator"], toks["viewer"], toks["adapter"], toks["admin"]
    try:
        for _ in range(50):
            try:
                s, v = req(port, "GET", "/api/health"); break
            except Exception: time.sleep(0.1)
        check(f"{port} health 0.5.0 fake-ssh", s == 200 and v["version"] == "0.5.0" and v["tier"] == "fake-ssh", str(v))
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                html = r.read().decode()
            check(f"{port} gui devices+compare", (not no_ui) and "Devices" in html and "Pre | Expected | Post" in html)
        except urllib.error.HTTPError as e:
            check(f"{port} gui devices+compare", no_ui and e.code == 404)
        s, v = req(port, "GET", "/api/openapi.json", vw)
        check(f"{port} openapi m2 paths", s == 200 and "/api/devices" in v["paths"]
              and "/api/collection-runs" in v["paths"] and v["info"]["version"] == "0.5.0")
        # pack publish
        s, v = req(port, "POST", "/api/packs", op, PACK)
        check(f"{port} pack publish", s == 201, str(v))
        pack_id = v["id"]
        s, v = req(port, "POST", "/api/packs", op, IOSXE_PACK)
        iosxe_pack_id = v["id"]
        # device CRUD + RBAC + validation
        dev = {"name": "leaf1", "host": "leaf1.example", "port": 22,
               "vendor": "eos", "credential_ref": "env:FW_DEVICE_CRED"}
        s, _ = req(port, "POST", "/api/devices", vw, dev)
        check(f"{port} viewer cannot create device", s == 403)
        s, _ = req(port, "POST", "/api/devices", ad, dev)
        check(f"{port} adapter cannot create device", s == 403)
        s, _ = req(port, "POST", "/api/devices", op, dict(dev, host="-oProxyCommand=evil"))
        check(f"{port} host injection rejected", s == 400)
        s, _ = req(port, "POST", "/api/devices", op, dict(dev, **{"pass" + "word": "hunter2value"}))
        check(f"{port} raw password field banned", s == 400)
        s, _ = req(port, "POST", "/api/devices", op, dict(dev, credential_ref="hunter2value"))
        check(f"{port} credential value as ref rejected", s == 400)
        s, v = req(port, "POST", "/api/devices", op, dev)
        check(f"{port} device create not_enrolled", s == 201 and v["host_key_status"] == "not_enrolled"
              and v["host_key_fingerprint"] is None, str(v))
        dev_id = v["id"]
        check(f"{port} credential value not in device view", "fake-cred-pass-9f3" not in json.dumps(v))
        s, v = req(port, "GET", "/api/devices", vw)
        check(f"{port} device list", s == 200 and len(v["devices"]) == 1)
        # no auto-TOFU: collection before enrollment = UNKNOWN, ssh never invoked
        body = {"device_id": dev_id, "pack_id": pack_id, "stage": "pre",
                "intent": {"peer": "10.0.0.1"}, "idempotency_key": f"pre-enroll-{port}", "wait": True}
        s, v = req(port, "POST", "/api/collection-runs", op, body)
        check(f"{port} unenrolled collection UNKNOWN", s == 201 and v["overall"] == "UNKNOWN"
              and v["collection_error"]["kind"] == "host_key_not_enrolled", str(v)[:300])
        check(f"{port} no ssh before enrollment", ssh_invocations(log) == [])
        # probe enrolls nothing; enroll needs confirm + valid fingerprint + operator
        s, v = req(port, "POST", f"/api/devices/{dev_id}/host-key/probe", op, {})
        check(f"{port} probe presented fp", s == 200 and v["presented_fingerprint"] == fingerprint(EOS_BLOB)
              and v["enrolled"] is False, str(v))
        s, v = req(port, "GET", f"/api/devices/{dev_id}", op)
        check(f"{port} probe did not enroll", v["host_key_status"] == "not_enrolled")
        s, _ = req(port, "POST", f"/api/devices/{dev_id}/host-key/enroll", ad,
                   {"fingerprint": fingerprint(EOS_BLOB), "confirm": True})
        check(f"{port} adapter cannot enroll", s == 403)
        s, _ = req(port, "POST", f"/api/devices/{dev_id}/host-key/enroll", op,
                   {"fingerprint": fingerprint(EOS_BLOB)})
        check(f"{port} enroll needs confirm", s == 400)
        s, v = req(port, "POST", f"/api/devices/{dev_id}/host-key/enroll", op,
                   {"fingerprint": fingerprint(EOS_BLOB), "confirm": True})
        check(f"{port} enroll pinned", s == 200 and v["host_key_status"] == "enrolled"
              and v["host_key_fingerprint"] == fingerprint(EOS_BLOB), str(v))
        # injection via intent rejected before ssh
        before = len(ssh_invocations(log))
        s, _ = req(port, "POST", "/api/collection-runs", op,
                   dict(body, idempotency_key=f"inj-{port}", intent={"peer": "10.0.0.1;reload"}))
        check(f"{port} intent injection rejected", s == 400 and len(ssh_invocations(log)) == before)
        # pre collection PASS over fake ssh + snapshot
        s, pre = req(port, "POST", "/api/collection-runs", op,
                     dict(body, idempotency_key=f"pre-{port}"))
        check(f"{port} pre collection PASS", s == 201 and pre["overall"] == "PASS"
              and pre["status"] == "COMPLETED", str(pre)[:300])
        check(f"{port} snapshot id present", bool(pre.get("snapshot_id")))
        inv = ssh_invocations(log)
        ssh_calls = [i for i in inv if i["bin"] == "ssh"]
        check(f"{port} ssh strict options + catalogue cmd",
              any("StrictHostKeyChecking=yes" in i["argv"] for i in ssh_calls)
              and any(i["argv"][-1] == "terminal length 0\nshow ip bgp summary" for i in ssh_calls))  # M3 catalogue session-setup prefix
        check(f"{port} credential not in ssh argv/log",
              "fake-cred-pass-9f3" not in json.dumps(inv))
        s, v = req(port, "GET", "/api/snapshots", vw)
        check(f"{port} snapshots listed", s == 200 and len(v["snapshots"]) >= 1)
        s, v = req(port, "GET", f"/api/snapshots/{pre['snapshot_id']}", vw)
        check(f"{port} snapshot doc no raw secret", s == 200 and "0822455D0A16" not in json.dumps(v))
        # evidence redacted, adapter refs only
        s, v = req(port, "GET", f"/api/check-runs/{pre['id']}/evidence", op)
        check(f"{port} evidence redacted", s == 200 and "0822455D0A16" not in json.dumps(v)
              and "[REDACTED]" in json.dumps(v))
        # post collection FAIL (BGP down) + compare Pre|Expected|Post
        write_scenario(scen, outputs={"show ip bgp summary": BGP_DOWN, "show version": VERSION})
        s, post = req(port, "POST", "/api/collection-runs", op,
                      dict(body, idempotency_key=f"post-{port}", stage="post", pre_run_id=pre["id"]))
        check(f"{port} post collection FAIL", s == 201 and post["overall"] == "FAIL", str(post)[:300])
        s, v = req(port, "POST", "/api/snapshots/compare", vw,
                   {"pre_run_id": pre["id"], "post_run_id": post["id"]})
        rows = {r["check"]: r for r in v.get("rows", [])}
        check(f"{port} compare rows pre/expected/post",
              s == 200 and rows["bgp-established"]["pre"]["verdict"] == "PASS"
              and rows["bgp-established"]["post"]["verdict"] == "FAIL"
              and rows["bgp-established"]["transition"] == "FAIL"
              and rows["version-raw"]["transition"] == "PASS"
              and "expected" in rows["bgp-established"], str(v)[:300])
        check(f"{port} compare overall FAIL", v["compare_overall"] == "FAIL")
        s, v = req(port, "GET", f"/api/check-runs/{post['id']}/compare", vw)
        check(f"{port} run compare endpoint", s == 200 and v["columns"] == ["pre", "expected", "post"]
              and len(v["rows"]) == 2)
        # N/A selector: fresh N/A excluded, not PASS-inflated
        write_scenario(scen)
        now = int(time.time())
        s, v = req(port, "POST", "/api/collection-runs", op,
                   dict(body, idempotency_key=f"na-{port}",
                        selectors={"bgp-established": {"applicable": False, "reason": "no bgp",
                                   "source": "inv", "source_ts": now}}))
        check(f"{port} fresh N/A + PASS overall", s == 201 and v["overall"] == "PASS"
              and v["counts"]["by_verdict"].get("NOT_APPLICABLE") == 1, str(v)[:300])
        # host-key mismatch refuses before auth (ssh not invoked)
        write_scenario(scen, host_key_blob_b64=SPOOF_BLOB)
        before_ssh = len([i for i in ssh_invocations(log) if i["bin"] == "ssh"])
        s, v = req(port, "POST", "/api/collection-runs", op,
                   dict(body, idempotency_key=f"mismatch-{port}"))
        after_ssh = len([i for i in ssh_invocations(log) if i["bin"] == "ssh"])
        check(f"{port} mismatch UNKNOWN refused", s == 201 and v["overall"] == "UNKNOWN"
              and v["collection_error"]["kind"] == "host_key_mismatch", str(v)[:300])
        check(f"{port} mismatch ssh never invoked", after_ssh == before_ssh)
        # auth failure UNKNOWN + breaker opens at threshold 2, then no ssh
        write_scenario(scen, auth_fail=True)
        for n in (1, 2):
            s, v = req(port, "POST", "/api/collection-runs", op,
                       dict(body, idempotency_key=f"auth{n}-{port}"))
            check(f"{port} auth fail {n} UNKNOWN", s == 201 and v["overall"] == "UNKNOWN"
                  and v["collection_error"]["kind"] == "auth_failure", str(v)[:200])
        s, v = req(port, "GET", "/api/credentials/state", vw)
        creds = {c["credential_ref"]: c for c in v["credentials"]}
        check(f"{port} breaker open visible", creds["env:FW_DEVICE_CRED"]["state"] == "open"
              and creds["env:FW_DEVICE_CRED"]["failures"] == 2, str(v))
        check(f"{port} breaker view no secret", "fake-cred-pass-9f3" not in json.dumps(v))
        write_scenario(scen)  # device healthy again, but breaker still open
        before_ssh = len([i for i in ssh_invocations(log) if i["bin"] == "ssh"])
        s, v = req(port, "POST", "/api/collection-runs", op,
                   dict(body, idempotency_key=f"breaker-{port}"))
        after_ssh = len([i for i in ssh_invocations(log) if i["bin"] == "ssh"])
        check(f"{port} breaker open UNKNOWN no ssh", s == 201 and v["overall"] == "UNKNOWN"
              and v["collection_error"]["kind"] == "circuit_open" and after_ssh == before_ssh,
              str(v)[:200])
        s, _ = req(port, "POST", "/api/credentials/reset", op, {"credential_ref": "env:FW_DEVICE_CRED"})
        check(f"{port} breaker reset admin only", s == 403)
        s, v = req(port, "POST", "/api/credentials/reset", adm, {"credential_ref": "env:FW_DEVICE_CRED"})
        check(f"{port} breaker reset", s == 200 and v["state"] == "closed")
        # IOS-XE device + pack over fake ssh
        s, v = req(port, "POST", "/api/devices", op,
                   {"name": "core1", "host": "core1.example", "port": 22,
                    "vendor": "iosxe", "credential_ref": "env:FW_DEVICE_CRED"})
        iosxe_dev = v["id"]
        req(port, "POST", f"/api/devices/{iosxe_dev}/host-key/enroll", op,
            {"fingerprint": fingerprint(EOS_BLOB), "confirm": True})
        s, v = req(port, "POST", "/api/collection-runs", op,
                   {"device_id": iosxe_dev, "pack_id": iosxe_pack_id, "stage": "health",
                    "intent": {}, "idempotency_key": f"iosxe-{port}", "wait": True})
        check(f"{port} iosxe collection PASS", s == 201 and v["overall"] == "PASS", str(v)[:200])
        # vendor mismatch pack/device refused
        s, _ = req(port, "POST", "/api/collection-runs", op,
                   {"device_id": iosxe_dev, "pack_id": pack_id, "stage": "health",
                    "intent": {"peer": "10.0.0.1"}, "idempotency_key": f"vm-{port}", "wait": True})
        check(f"{port} vendor mismatch refused", s == 400)
        # convergence: FAIL state settles to PASS within bounded polling
        write_scenario(scen, outputs={"show ip bgp summary": BGP_DOWN, "show version": VERSION})
        s, v = req(port, "POST", "/api/collection-runs", op,
                   dict(body, idempotency_key=f"conv-{port}", wait=False,
                        convergence={"timeout_secs": 6, "poll_interval_ms": 300}))
        conv_id = v["id"]
        time.sleep(0.8)
        write_scenario(scen)  # BGP establishes during convergence window
        deadline = time.time() + 15
        while time.time() < deadline:
            s, v = req(port, "GET", f"/api/collection-runs/{conv_id}", op)
            if v["status"] in ("COMPLETED", "FAILED", "CANCELLED"): break
            time.sleep(0.3)
        check(f"{port} convergence PASS attempts>1", v["overall"] == "PASS"
              and v["convergence"]["attempts"] > 1, str(v)[:300])
        # cancel: slow device + long convergence, cancel stops it
        write_scenario(scen, delay_secs=1.5,
                       outputs={"show ip bgp summary": BGP_DOWN, "show version": VERSION})
        s, v = req(port, "POST", "/api/collection-runs", op,
                   dict(body, idempotency_key=f"cancel-{port}", wait=False,
                        convergence={"timeout_secs": 60, "poll_interval_ms": 200}))
        cancel_id = v["id"]
        time.sleep(0.5)
        s, v = req(port, "POST", f"/api/collection-runs/{cancel_id}/cancel", op, {})
        check(f"{port} cancel requested", s == 200 and v["cancel_requested"] is True)
        deadline = time.time() + 15
        while time.time() < deadline:
            s, v = req(port, "GET", f"/api/collection-runs/{cancel_id}", op)
            if v["status"] == "CANCELLED": break
            time.sleep(0.3)
        check(f"{port} collection cancelled", v["status"] == "CANCELLED", str(v)[:200])
        write_scenario(scen)
        # device update host change resets pin; delete works
        s, v = req(port, "PUT", f"/api/devices/{iosxe_dev}", op,
                   {"name": "core1", "host": "core2.example", "port": 22,
                    "vendor": "iosxe", "credential_ref": "env:FW_DEVICE_CRED"})
        check(f"{port} host change resets host key", s == 200 and v["host_key_status"] == "not_enrolled")
        s, v = req(port, "DELETE", f"/api/devices/{iosxe_dev}", op)
        check(f"{port} device delete", s == 200 and v["deleted"] is True)
        # audit shows enrollment + collection actors
        s, v = req(port, "GET", "/api/audit", adm)
        actions = {a["action"] for a in v["audit"]}
        check(f"{port} audit enroll+collect", {"host-key-enroll", "collection-create",
              "ssh-collect", "credential-auth-failure"} <= actions, str(actions))
        # secrets absent from DB + WAL bytes (redaction + cred by reference)
        blob = b"".join(f.read_bytes() for f in dbdir.iterdir())
        check(f"{port} device secret absent DB/WAL", b"0822455D0A16" not in blob)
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
        run_mode(18793, False, tmp)
        run_mode(18794, True, tmp)
    print(f"E2E M2 {PASS}/{PASS+FAIL}")
    return 0 if FAIL == 0 else 1
if __name__ == "__main__":
    sys.exit(main())
