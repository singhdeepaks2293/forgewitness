#!/usr/bin/env python3
"""ForgeWitness M1 E2E: serve + --no-ui, auth/RBAC, injection, pack/run,
verdict edges, idempotency, redaction-before-persist proof. Fixture only."""
import json, os, pathlib, secrets, subprocess, sys, tempfile, time, urllib.request, urllib.error

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = ROOT / "target/debug/forgewitness"
PASS = FAIL = 0
def check(name, cond, extra=""):
    global PASS, FAIL
    if cond: PASS += 1; print(f"PASS {name}")
    else: FAIL += 1; print(f"FAIL {name} {extra}")

def req(port, method, path, token=None, body=None, host=None):
    r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": f"Bearer {token}"} if token else {}),
                 **({"Host": host} if host else {})})
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw or b"{}")
        except Exception: return e.code, {"raw": raw.decode(errors="ignore")}

BGP = "10.0.0.1 4 65001 100 100 5 0 0 01:00:00 Established 1240\npassword 7 0822455D0A16\n"
PACK = {"name": "router-health", "vendor": "eos",
        "intent_schema": {"peer": {"type": "ip"}, "min_prefixes": {"type": "int", "default": 10}},
        "checks": [
            {"name": "bgp-established", "stage": "both", "catalogue_id": "eos.bgp.summary",
             "parse": "textfsm", "expect": {"op": "field_eq", "field": "STATE", "value": "Established"},
             "on_fail": "block", "volatility": "state"},
            {"name": "version-raw", "stage": "both", "catalogue_id": "eos.version",
             "parse": "raw", "expect": {"op": "contains", "value": "4.32"},
             "on_fail": "warn", "volatility": "version"}]}

def run_mode(port, no_ui, tmp):
    users = tmp / f"users{port}.json"; dbdir = tmp / f"db{port}"; dbdir.mkdir()
    db = dbdir / "fa.db"
    toks = {r: secrets.token_hex(16) for r in ["admin", "operator", "viewer", "adapter"]}
    env = dict(os.environ, FORGEWITNESS_EVIDENCE_KEY=secrets.token_hex(32))
    for role, tok in toks.items():
        e = dict(env, FA_TOK=tok)
        subprocess.run([str(BIN), "user-add", "--users", str(users), "--name", role,
                        "--role", role, "--token-env", "FA_TOK"], env=e, check=True, capture_output=True)
    args = [str(BIN), "serve", "--bind", f"127.0.0.1:{port}", "--users", str(users), "--db", str(db)]
    if no_ui: args.append("--no-ui")
    proc = subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        for _ in range(50):
            try:
                s, v = req(port, "GET", "/api/health"); break
            except Exception: time.sleep(0.1)
        check(f"{port} health fake-ssh", s == 200 and v["tier"] == "fake-ssh" and v["contract"] == "forgecheck/1")
        check(f"{port} retention defaults", v["retention_days"] == {"raw": 30, "parsed": 90, "verdicts": 365})
        # GUI
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
                html = r.read().decode()
            check(f"{port} gui", (not no_ui) and "FIXTURE" in html)
        except urllib.error.HTTPError as e:
            check(f"{port} gui", no_ui and e.code == 404)
        s, _ = req(port, "GET", "/api/catalogue")
        check(f"{port} unauth 401", s == 401)
        s, v = req(port, "POST", "/api/login", toks["operator"])
        check(f"{port} login operator", s == 200 and v["role"] == "operator")
        s, v = req(port, "GET", "/api/catalogue", toks["viewer"])
        check(f"{port} catalogue", s == 200 and len(v["entries"]) >= 16)
        s, v = req(port, "GET", "/api/openapi.json", toks["viewer"])
        check(f"{port} openapi paths", s == 200 and len(v["paths"]) >= 12)
        # injection: free-form + bad intent
        bad = json.loads(json.dumps(PACK)); bad["checks"][0]["command"] = "show x; reload"
        s, _ = req(port, "POST", "/api/packs/validate", toks["operator"], bad)
        check(f"{port} free-form banned", s == 400)
        s, v = req(port, "POST", "/api/packs", toks["viewer"], PACK)
        check(f"{port} viewer cannot publish", s == 403)
        s, v = req(port, "POST", "/api/packs", toks["adapter"], PACK)
        check(f"{port} adapter cannot publish", s == 403)
        s, v = req(port, "POST", "/api/packs", toks["operator"], PACK)
        check(f"{port} pack publish hash", s == 201 and len(v["hash"]) == 64, str(v))
        pack_id, pack_hash = v["id"], v["hash"]
        # sample test raw+textfsm, secret redacted in response
        s, v = req(port, "POST", "/api/packs/test-sample", toks["operator"],
                   {"pack": PACK, "intent": {"peer": "10.0.0.1"},
                    "samples": {"bgp-established": BGP, "version-raw": "EOS 4.32.1"}})
        check(f"{port} sample PASS", s == 200 and v["overall"] == "PASS", str(v)[:200])
        check(f"{port} sample secret redacted", "0822455D0A16" not in json.dumps(v))
        # injection via intent at run time
        s, _ = req(port, "POST", "/api/check-runs", toks["adapter"],
                   {"pack_id": pack_id, "idempotency_key": f"bad-{port}",
                    "intent": {"peer": "10.0.0.1;reload"}, "samples": {}})
        check(f"{port} intent injection rejected", s == 400)
        # run: warn fail -> PASS_WITH_WARNINGS, gate ack
        body = {"pack_id": pack_id, "pack_hash": pack_hash, "idempotency_key": f"run-{port}",
                "stage": "post", "device": "fixture-router1", "correlation": "plan-1",
                "intent": {"peer": "10.0.0.1"},
                "samples": {"bgp-established": BGP, "version-raw": "EOS 4.28"}}
        s, v = req(port, "POST", "/api/check-runs", toks["adapter"], body)
        check(f"{port} run PWW", s == 201 and v["overall"] == "PASS_WITH_WARNINGS", str(v)[:300])
        run_id = v["id"]
        check(f"{port} approval pin", v["approval_pin"]["pack_hash"] == pack_hash and v["approval_pin"]["pre_run_ttl_secs"] == 3600)
        s, v2 = req(port, "POST", "/api/check-runs", toks["adapter"], body)
        check(f"{port} idempotent replay", s == 200 and v2["id"] == run_id and v2["idempotent_replay"] is True)
        s, v = req(port, "POST", f"/api/check-runs/{run_id}/gate", toks["operator"], {"action": "complete", "ack": False})
        check(f"{port} gate PWW no-ack blocked", s == 200 and v["allowed"] is False)
        s, v = req(port, "POST", f"/api/check-runs/{run_id}/gate", toks["operator"], {"action": "complete", "ack": True})
        check(f"{port} gate PWW ack allowed", s == 200 and v["allowed"] is True)
        s, v = req(port, "GET", f"/api/check-runs/{run_id}/compare", toks["viewer"])
        check(f"{port} compare rows", s == 200 and len(v["rows"]) == 2)
        s, v = req(port, "GET", f"/api/check-runs/{run_id}/evidence", toks["adapter"])
        check(f"{port} adapter evidence refs only", s == 200 and v["evidence"][0]["redacted_sample"] is None)
        s, v = req(port, "GET", f"/api/check-runs/{run_id}/evidence", toks["operator"])
        check(f"{port} operator evidence redacted", s == 200 and "0822455D0A16" not in json.dumps(v)
              and "[REDACTED]" in json.dumps(v))
        # zero applicable -> UNKNOWN
        now = int(time.time())
        body2 = dict(body, idempotency_key=f"zero-{port}",
                     selectors={"bgp-established": {"applicable": False, "reason": "no bgp", "source": "inv", "source_ts": now},
                                "version-raw": {"applicable": False, "reason": "n/a", "source": "inv", "source_ts": now}})
        s, v = req(port, "POST", "/api/check-runs", toks["operator"], body2)
        check(f"{port} zero applicable UNKNOWN", s == 201 and v["overall"] == "UNKNOWN", str(v)[:200])
        # stale N/A -> UNKNOWN check verdict
        body3 = dict(body, idempotency_key=f"stale-{port}",
                     selectors={"bgp-established": {"applicable": False, "reason": "x", "source": "inv", "source_ts": now - 99999}})
        s, v = req(port, "POST", "/api/check-runs", toks["operator"], body3)
        check(f"{port} stale N/A UNKNOWN", s == 201 and v["overall"] == "UNKNOWN")
        # rebinding defence
        s, _ = req(port, "GET", "/api/catalogue", toks["admin"], host="evil.example.com")
        check(f"{port} host rebinding denied", s == 403)
        s, v = req(port, "GET", "/api/audit", toks["admin"])
        check(f"{port} audit actor", s == 200 and any(a["action"] == "run-create" for a in v["audit"]))
        # redaction-before-persist: secret absent from DB + WAL bytes
        blob = b""
        for f in dbdir.iterdir():
            blob += f.read_bytes()
        check(f"{port} secret absent DB/WAL", b"0822455D0A16" not in blob)
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except Exception: proc.kill()

def main():
    if not BIN.exists():
        print("build first: cargo build"); return 1
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        run_mode(18791, False, tmp)
        run_mode(18792, True, tmp)
    print(f"E2E {PASS}/{PASS+FAIL}")
    return 0 if FAIL == 0 else 1
if __name__ == "__main__":
    sys.exit(main())
