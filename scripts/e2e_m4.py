#!/usr/bin/env python3
"""ForgeWitness M4 E2E: mock ForgeCTM adapter client scenario.
Adapter actor creates/reads own pre/post runs, evaluates gates
without ack, cannot publish/raw/enroll/ack; PWW needs operator ack;
FAIL/UNKNOWN gates closed; idempotent retry replays. Fixture/mock
only, no real device, no real ForgeCTM. Both serve modes."""
import json, os, pathlib, secrets, subprocess, sys, tempfile, time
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
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, {"raw": raw.decode(errors="ignore")}

BGP = "10.0.0.1 4 65001 100 100 5 0 0 01:00:00 Established 1240\n"
PACK = {"name": "adapter-health", "vendor": "eos",
        "intent_schema": {"peer": {"type": "ip"}},
        "checks": [
            {"name": "bgp-established", "stage": "both", "catalogue_id": "eos.bgp.summary",
             "parse": "textfsm", "expect": {"op": "field_eq", "field": "STATE", "value": "Established"},
             "on_fail": "block", "volatility": "state"},
            {"name": "version-raw", "stage": "both", "catalogue_id": "eos.version",
             "parse": "raw", "expect": {"op": "contains", "value": "4.32"},
             "on_fail": "warn", "volatility": "version"}]}

def run_mode(port, no_ui, tmp):
    users = tmp / f"users{port}.json"; dbdir = tmp / f"db{port}"; dbdir.mkdir()
    toks = {r: secrets.token_hex(16) for r in ["admin", "operator", "viewer", "adapter"]}
    env = dict(os.environ, FORGEWITNESS_EVIDENCE_KEY=secrets.token_hex(32))
    for role, tok in toks.items():
        subprocess.run([str(BIN), "user-add", "--users", str(users), "--name", role,
                        "--role", role, "--token-env", "FA_TOK"],
                       env=dict(env, FA_TOK=tok), check=True, capture_output=True)
    args = [str(BIN), "serve", "--bind", f"127.0.0.1:{port}",
            "--users", str(users), "--db", str(dbdir / "fw.db")]
    if no_ui: args.append("--no-ui")
    proc = subprocess.Popen(args, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    op, vw, ad = toks["operator"], toks["viewer"], toks["adapter"]
    try:
        for _ in range(50):
            try:
                s, v = req(port, "GET", "/api/health"); break
            except Exception: time.sleep(0.1)
        check(f"{port} health 0.5.0 adapter contract",
              s == 200 and v["version"] == "0.5.0" and v["contract"] == "forgecheck/1"
              and "cannot" in json.dumps(v.get("adapter", {})), str(v)[:300])
        s, v = req(port, "POST", "/api/packs", op, PACK)
        pack_id, pack_hash, pack_ver = v["id"], v["hash"], v["version"]
        check(f"{port} operator publishes pack", s == 201, str(v))
        # adapter scoping: cannot publish / validate / device / enroll
        for path, body in [("/api/packs", PACK), ("/api/packs/validate", PACK),
                           ("/api/devices", {"name": "x", "host": "h", "vendor": "eos",
                                             "credential_ref": "env:A"})]:
            s, _ = req(port, "POST", path, ad, body)
            check(f"{port} adapter denied {path}", s == 403, str(s))
        s, dev = req(port, "POST", "/api/devices", op,
                     {"name": "leaf-01", "host": "127.0.0.1", "vendor": "eos",
                      "credential_ref": "env:A"})
        s, _ = req(port, "POST", f"/api/devices/{dev['id']}/host-key/enroll", ad,
                   {"fingerprint": "SHA256:" + "A" * 43, "confirm": True})
        check(f"{port} adapter cannot enroll host key", s == 403, str(s))
        # mock ForgeCTM pre-check via adapter, intent_snapshot alias
        pre_body = {"pack_id": pack_id, "pack_version": pack_ver, "pack_hash": pack_hash,
                    "idempotency_key": f"adapter-pre-{port}", "stage": "pre",
                    "device": "leaf-01", "correlation": "push_plan:7",
                    "intent_snapshot": {"peer": "10.0.0.1"},
                    "samples": {"bgp-established": BGP, "version-raw": "EOS 4.32.1"}}
        s, pre = req(port, "POST", "/api/check-runs", ad, pre_body)
        check(f"{port} adapter pre PASS + pin version + evidence_ref",
              s == 201 and pre["overall"] == "PASS" and pre["pack_version"] == pack_ver
              and pre["approval_pin"]["pack_version"] == pack_ver
              and pre["evidence_ref"]["raw_evidence_included"] is False
              and pre["gate"]["submit"]["allowed"] is True, str(pre)[:400])
        s, replay = req(port, "POST", "/api/check-runs", ad, pre_body)
        check(f"{port} idempotent retry replays same run",
              s == 200 and replay["id"] == pre["id"] and replay["idempotent_replay"] is True)
        s, gate = req(port, "POST", f"/api/check-runs/{pre['id']}/gate", ad,
                      {"action": "submit", "ack": False})
        check(f"{port} adapter evaluates submit gate PASS",
              s == 200 and gate["allowed"] is True and gate["contract"] == "forgecheck/1", str(gate))
        # pack pin mismatch refused
        s, _ = req(port, "POST", "/api/check-runs", ad,
                   dict(pre_body, idempotency_key=f"badver-{port}", pack_version=99))
        check(f"{port} pack_version mismatch 409", s == 409, str(s))
        # PWW post: adapter/viewer ack denied, operator ack audited-allowed
        post_body = dict(pre_body, idempotency_key=f"adapter-post-{port}", stage="post",
                         pre_run_id=pre["id"],
                         samples={"bgp-established": BGP, "version-raw": "EOS 4.28"})
        s, post = req(port, "POST", "/api/check-runs", ad, post_body)
        check(f"{port} adapter post PWW", s == 201 and post["overall"] == "PASS_WITH_WARNINGS", str(post)[:300])
        s, gate = req(port, "POST", f"/api/check-runs/{post['id']}/gate", ad,
                      {"action": "complete", "ack": False})
        check(f"{port} PWW gate closed without ack + requires_ack",
              s == 200 and gate["allowed"] is False and gate["requires_ack"] is True)
        for tok, who in [(ad, "adapter"), (vw, "viewer")]:
            s, _ = req(port, "POST", f"/api/check-runs/{post['id']}/gate", tok,
                       {"action": "complete", "ack": True})
            check(f"{port} {who} cannot ack warnings", s == 403, str(s))
        s, gate = req(port, "POST", f"/api/check-runs/{post['id']}/gate", op,
                      {"action": "complete", "ack": True, "ack_reason": "version warn accepted"})
        check(f"{port} operator ack opens PWW gate",
              s == 200 and gate["allowed"] is True and gate["ack_actor"] == "operator", str(gate))
        # FAIL + UNKNOWN gates closed even with ack; rollback offered only
        for stage, samples, want in [
                ("post", {"bgp-established": "garbage", "version-raw": "EOS 4.32"}, "FAIL"),
                ("post", {}, "UNKNOWN")]:
            body = dict(pre_body, idempotency_key=f"adapter-{want}-{port}", stage=stage,
                        pre_run_id=pre["id"], samples=samples)
            s, run = req(port, "POST", "/api/check-runs", ad, body)
            s2, gate = req(port, "POST", f"/api/check-runs/{run['id']}/gate", op,
                           {"action": "complete", "ack": True})
            check(f"{port} {want} complete gate closed, rollback offered not auto",
                  run["overall"] == want and gate["allowed"] is False
                  and gate["rollback_offered"] is True and gate["auto_rollback"] is False,
                  str((run.get("overall"), gate)))
        # adapter evidence refs only; own-run scoping vs operator run
        s, v = req(port, "GET", f"/api/check-runs/{pre['id']}/evidence", ad)
        check(f"{port} adapter evidence refs only",
              s == 200 and v["evidence"][0]["redacted_sample"] is None)
        s, oprun = req(port, "POST", "/api/check-runs", op,
                       dict(pre_body, idempotency_key=f"op-run-{port}"))
        for method, path, body in [("GET", f"/api/check-runs/{oprun['id']}", None),
                                   ("GET", f"/api/check-runs/{oprun['id']}/evidence", None),
                                   ("POST", f"/api/check-runs/{oprun['id']}/gate",
                                    {"action": "submit", "ack": False})]:
            s, _ = req(port, method, path, ad, body)
            check(f"{port} adapter cannot access operator run {path.split('/')[-1]}", s == 403, str(s))
        s, spec = req(port, "GET", "/api/openapi.json", ad)
        check(f"{port} openapi 0.5.0 forgecheck/1",
              spec["info"]["version"] == "0.5.0" and "forgecheck/1" in spec["info"]["description"])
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
    print(f"E2E M4 {PASS}/{PASS+FAIL}")
    return 0 if FAIL == 0 else 1
if __name__ == "__main__":
    sys.exit(main())
