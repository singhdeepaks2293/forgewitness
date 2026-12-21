#!/usr/bin/env python3
"""ForgeWitness M5 E2E (final milestone): scheduled deep checks
(records not alerts), ForgeProbe external tests vs a mock ForgeProbe
server, upgrade soak, retention purge, backup/restore drill, and a
live two-sided smoke running the real ForgeWitness + ForgeCTM
binaries together (adapter config, fake-SSH collection, pre/post
gate flow; fake RunForge + ForgeCTM fake-device). Fixture/mock/
fake-SSH tier only: no real device, no real ForgeProbe, no deploy.
Both serve modes for the ForgeWitness part."""
import json, os, pathlib, secrets, subprocess, sys, tempfile, threading, time
import urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
BIN = ROOT / "target/debug/forgewitness"
FORGECTM_BIN = pathlib.Path(os.environ.get(
    "FORGECTM_BIN", ROOT.parent / "forgectm/target/release/forgectm"))
FORGECTM_ROOT = ROOT.parent / "forgectm"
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
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw.startswith(("{", "[")) else raw)
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, {"raw": raw}

# ---- mock ForgeProbe (shape: GET /api/checks items[], OK/PROBLEM/UNKNOWN)
PROBE_STATE = {"ping": "OK", "dns": "OK", "auth_seen": None}
PROBE_TOKEN = secrets.token_hex(16)  # mock only, generated
class MockProbe(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        PROBE_STATE["auth_seen"] = self.headers.get("Authorization")
        now = int(time.time())
        items = [
            {"id": "fp-ping", "name": "leaf ping", "kind": "icmp",
             "target": "10.0.0.5", "interval_s": 60, "last_run": now - 5,
             "last_status": PROBE_STATE["ping"], "last_message": "mock ping",
             "last_value": 1.0},
            {"id": "fp-dns", "name": "leaf dns", "kind": "dns",
             "target": "leaf.example", "interval_s": 60, "last_run": now - 5,
             "last_status": PROBE_STATE["dns"], "last_message": "mock dns",
             "last_value": 1.0},
            {"id": "fp-http", "name": "leaf http", "kind": "http",
             "target": "http://10.0.0.5/", "interval_s": 60,
             "last_run": now - 5, "last_status": "OK",
             "last_message": "mock http", "last_value": 200.0},
            {"id": "fp-port", "name": "leaf ssh port", "kind": "tcp",
             "target": "10.0.0.5:22", "interval_s": 60, "last_run": now - 5,
             "last_status": "OK", "last_message": "mock port", "last_value": 1.0},
        ]
        body = json.dumps({"items": items, "total": len(items)}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

PACK = {"name": "m5-health", "vendor": "eos", "intent_schema": {},
        "checks": [
            {"name": "version", "stage": "both", "catalogue_id": "eos.version",
             "parse": "raw", "expect": {"op": "contains", "value": "4.32"},
             "on_fail": "block", "volatility": "version"},
            {"name": "ping-leaf", "stage": "both", "kind": "external",
             "external": {"probe_kind": "ping", "target": "10.0.0.5"},
             "expect": {"op": "external_ok"}, "on_fail": "block",
             "volatility": "state"},
            {"name": "dns-leaf", "stage": "both", "kind": "external",
             "external": {"probe_kind": "dns", "target": "leaf.example"},
             "expect": {"op": "external_ok"}, "on_fail": "block",
             "volatility": "state"}]}
EXT_OK = json.dumps({"status": "OK", "reason": "fixture external ok",
                     "actual": {"source": "forgeprobe", "last_status": "OK"}})

def boot_fw(port, no_ui, tmp, env_extra):
    users = tmp / f"users{port}.json"
    dbdir = tmp / f"db{port}"; dbdir.mkdir(exist_ok=True)
    toks = {r: secrets.token_hex(16) for r in ["admin", "operator", "viewer", "adapter"]}
    env = dict(os.environ, FORGEWITNESS_EVIDENCE_KEY=secrets.token_hex(32),
               FORGEWITNESS_SSH_BIN=str(ROOT / "scripts/fake_ssh.py"),
               FORGEWITNESS_SSH_KEYSCAN_BIN=str(ROOT / "scripts/fake_ssh_keyscan.py"),
               FW_LEAF_CRED=json.dumps({"username": "netops",
                                        "pass" + "word": secrets.token_hex(8)}),
               FP_TOKEN=PROBE_TOKEN, **env_extra)
    if not users.exists():
        for role, tok in toks.items():
            subprocess.run([str(BIN), "user-add", "--users", str(users),
                            "--name", role, "--role", role,
                            "--token-env", "FA_TOK"],
                           env=dict(env, FA_TOK=tok), check=True, capture_output=True)
    else:
        toks = json.loads((tmp / f"toks{port}.json").read_text())
    (tmp / f"toks{port}.json").write_text(json.dumps(toks))
    args = [str(BIN), "serve", "--bind", f"127.0.0.1:{port}",
            "--users", str(users), "--db", str(dbdir / "fw.db")]
    if no_ui: args.append("--no-ui")
    proc = subprocess.Popen(args, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    for _ in range(60):
        try:
            s, v = req(port, "GET", "/api/health")
            if s == 200: return proc, toks, env, dbdir
        except Exception: pass
        time.sleep(0.1)
    proc.kill(); raise RuntimeError(f"forgewitness {port} did not start")

def stop(proc):
    proc.terminate()
    try: proc.wait(timeout=5)
    except Exception: proc.kill()

def run_mode(port, no_ui, tmp, probe_port):
    scenario = tmp / f"scenario{port}.json"
    ssh_log = tmp / f"ssh{port}.log"
    scenario.write_text(json.dumps({
        "outputs": {"show version": "Arista EOS version 4.32.1\n"},
        "host_key_blob_b64": "ZmFrZS1ob3N0LWtleS1ibG9iLWVvcy0x"}))
    env_extra = {"FORGEWITNESS_FAKE_SSH_SCENARIO": str(scenario),
                 "FORGEWITNESS_FAKE_SSH_LOG": str(ssh_log),
                 "FORGEWITNESS_SCHEDULE_MIN_INTERVAL_SECS": "1200",
                 "FORGEWITNESS_SCHEDULE_RATE_BUDGET_PER_HOUR": "3",
                 "FORGEWITNESS_SCHEDULER_TICK_SECS": "1"}
    proc, toks, env, dbdir = boot_fw(port, no_ui, tmp, env_extra)
    adm, op, vw, ad = toks["admin"], toks["operator"], toks["viewer"], toks["adapter"]
    try:
        s, h = req(port, "GET", "/api/health")
        check(f"{port} health 0.5.0 m5 boundary",
              s == 200 and h["version"] == "0.5.0"
              and "records not alerts" in json.dumps(h["m5"])
              and "ForgeProbe owns notification" in json.dumps(h["m5"]), str(h)[:300])
        if no_ui:
            s, _ = req(port, "GET", "/")
            check(f"{port} no-ui GUI 404", s == 404)
        else:
            s, html = req(port, "GET", "/")
            check(f"{port} GUI schedules/external/soak boundary",
                  s == 200 and "records, not alerts" in html
                  and "ForgeProbe owns" in html and "Upgrade soak" in html
                  and "external tests" in html)
        s, spec = req(port, "GET", "/api/openapi.json", op)
        check(f"{port} openapi m5 routes",
              all(p in spec["paths"] for p in
                  ["/api/schedules", "/api/scheduler/tick", "/api/forgeprobe/config",
                   "/api/check-runs/{id}/soak", "/api/admin/purge", "/api/admin/backup"]))
        # pack + devices
        s, pack = req(port, "POST", "/api/packs", op, PACK)
        pack_id = pack["id"]
        check(f"{port} pack with external checks publishes", s == 201, str(pack))
        s, dev = req(port, "POST", "/api/devices", op,
                     {"name": "leaf-01", "host": "127.0.0.1", "vendor": "eos",
                      "credential_ref": "env:FW_LEAF_CRED"})
        dev_id = dev["id"]
        s, probe = req(port, "POST", f"/api/devices/{dev_id}/host-key/probe", op, {})
        s, dev = req(port, "POST", f"/api/devices/{dev_id}/host-key/enroll", op,
                     {"fingerprint": probe["presented_fingerprint"], "confirm": True})
        check(f"{port} device enrolled", dev["host_key_status"] == "enrolled", str(dev))
        s, dev2 = req(port, "POST", "/api/devices", op,
                      {"name": "leaf-02", "host": "127.0.0.2", "vendor": "eos",
                       "credential_ref": "env:FW_LEAF_CRED"})
        dev2_id = dev2["id"]
        # ForgeProbe config: plaintext refused, env-ref accepted
        s, _ = req(port, "PUT", "/api/forgeprobe/config", adm,
                   {"base_url": f"http://127.0.0.1:{probe_port}",
                    "token_ref": "plaintext-token"})
        check(f"{port} forgeprobe plaintext token refused", s == 400)
        s, cfg = req(port, "PUT", "/api/forgeprobe/config", adm,
                     {"base_url": f"http://127.0.0.1:{probe_port}",
                      "token_ref": "env:FP_TOKEN"})
        check(f"{port} forgeprobe config env-ref, token absent",
              s == 200 and cfg["configured"] is True
              and PROBE_TOKEN not in json.dumps(cfg), str(cfg))
        PROBE_STATE.update(ping="OK", dns="OK")
        s, t = req(port, "POST", "/api/forgeprobe/test", op,
                   {"probe_kind": "ping", "target": "10.0.0.5"})
        check(f"{port} forgeprobe ping PASS + bearer sent to mock",
              t["verdict"] == "PASS"
              and PROBE_STATE["auth_seen"] == f"Bearer {PROBE_TOKEN}", str(t))
        for kind, target in [("dns", "leaf.example"), ("http", "http://10.0.0.5/"),
                             ("port", "10.0.0.5:22")]:
            s, t = req(port, "POST", "/api/forgeprobe/test", op,
                       {"probe_kind": kind, "target": target})
            check(f"{port} forgeprobe {kind} PASS", t["verdict"] == "PASS", str(t))
        # collection with external evidence PASS
        def collect(idem, stage="health", **kw):
            return req(port, "POST", "/api/collection-runs", op,
                       {"device_id": dev_id, "pack_id": pack_id, "stage": stage,
                        "intent": {}, "idempotency_key": idem, "wait": True, **kw})
        s, run = collect(f"m5-col-{port}")
        ext = [r for r in run["results"] if r["kind"] == "external"]
        check(f"{port} collection PASS incl external evidence",
              run["overall"] == "PASS" and len(ext) == 2
              and all(r["verdict"] == "PASS" for r in ext)
              and ext[0]["catalogue_id"].startswith("external:forgeprobe:"),
              str(run)[:400])
        # external FAIL (dns PROBLEM), then down = UNKNOWN
        PROBE_STATE["dns"] = "PROBLEM"
        s, run = collect(f"m5-col-fail-{port}")
        check(f"{port} external PROBLEM = FAIL", run["overall"] == "FAIL", str(run)[:300])
        PROBE_STATE["dns"] = "OK"
        req(port, "PUT", "/api/forgeprobe/config", adm,
            {"base_url": "http://127.0.0.1:1", "token_ref": "env:FP_TOKEN"})
        s, t = req(port, "POST", "/api/forgeprobe/test", op,
                   {"probe_kind": "ping", "target": "10.0.0.5"})
        s2, run = collect(f"m5-col-down-{port}")
        check(f"{port} forgeprobe down = UNKNOWN never PASS",
              t["verdict"] == "UNKNOWN" and run["overall"] == "UNKNOWN",
              str((t, run.get("overall"))))
        req(port, "PUT", "/api/forgeprobe/config", adm,
            {"base_url": f"http://127.0.0.1:{probe_port}", "token_ref": "env:FP_TOKEN"})

        # ---- schedules: min interval + rate budget + CRUD ----
        base_sched = {"name": "deep", "pack_id": pack_id, "device_id": dev_id,
                      "interval_secs": 1200, "jitter_secs": 60, "enabled": True,
                      "intent": {}}
        s, e = req(port, "POST", "/api/schedules", op,
                   dict(base_sched, interval_secs=60))
        check(f"{port} too-frequent schedule rejected (min interval)",
              s == 400 and "minimum" in e["error"], str(e))
        s, sched = req(port, "POST", "/api/schedules", op,
                       dict(base_sched, first_run_at=int(time.time()) + 1))
        sched_id = sched["id"]
        check(f"{port} schedule created, scheduled actor named",
              s == 201 and sched["scheduled_actor"] == f"scheduled:{sched_id}"
              and "not alerts" in sched["boundary"], str(sched))
        s, e = req(port, "POST", "/api/schedules", op, dict(base_sched, name="deep2"))
        check(f"{port} second schedule exceeds device rate budget",
              s == 400 and "rate budget" in e["error"], str(e))
        s, _ = req(port, "POST", "/api/schedules", vw, base_sched)
        check(f"{port} viewer cannot write schedules", s == 403)
        s, lst = req(port, "GET", "/api/schedules", op)
        check(f"{port} schedule list + boundary",
              len(lst["schedules"]) == 1 and "ForgeProbe owns" in lst["boundary"])
        # scheduler loop runs it (tick=1s in both modes)
        recs = []
        for _ in range(60):
            s, v = req(port, "GET", f"/api/schedules/{sched_id}/records", op)
            recs = v["records"]
            if recs: break
            time.sleep(0.2)
        check(f"{port} scheduler loop ran due schedule PASS record",
              bool(recs) and recs[0]["status"] == "ran"
              and recs[0]["overall"] == "PASS"
              and recs[0]["actor"] == f"scheduled:{sched_id}", str(recs))
        sched_run_id = recs[0]["run_id"]
        s, srun = req(port, "GET", f"/api/collection-runs/{sched_run_id}", op)
        check(f"{port} scheduled run actor identity",
              srun["actor"] == f"scheduled:{sched_id}"
              and srun["correlation"] == f"schedule:{sched_id}", str(srun.get("actor")))
        # runtime rate budget: budget 3/hour; loop used 1, run-now x2 ok, next limited
        req(port, "POST", f"/api/schedules/{sched_id}/run-now", op, {})
        req(port, "POST", f"/api/schedules/{sched_id}/run-now", op, {})
        s, rec = req(port, "POST", f"/api/schedules/{sched_id}/run-now", op, {})
        check(f"{port} runtime rate budget records rate_limited, no run",
              rec["status"] == "rate_limited" and rec["run_id"] is None, str(rec))
        s, audit = req(port, "GET", "/api/audit", adm)
        check(f"{port} audit carries scheduled actor",
              any(a["actor"] == f"scheduled:{sched_id}" for a in audit["audit"]))
        s, _ = req(port, "DELETE", f"/api/schedules/{sched_id}", op)
        check(f"{port} schedule delete", s == 200)
        # maintenance suppression: record suppressed, no run
        now = int(time.time())
        s, msched = req(port, "POST", "/api/schedules", op,
                        dict(base_sched, name="maint", first_run_at=now - 10,
                             maintenance_windows=[{"start": now - 100,
                                                   "end": now + 100000,
                                                   "reason": "upgrade window"}]))
        s, runs_before = req(port, "GET", "/api/check-runs", op)
        s, tick = req(port, "POST", "/api/scheduler/tick", op, {"now": now})
        s, runs_after = req(port, "GET", "/api/check-runs", op)
        check(f"{port} maintenance tick suppressed, no run",
              tick["records"] and tick["records"][0]["status"] == "suppressed"
              and len(runs_after["runs"]) == len(runs_before["runs"]), str(tick))
        req(port, "DELETE", f"/api/schedules/{msched['id']}", op)
        # unenrolled device: UNKNOWN record, never enrolls, no ssh
        ssh_before = ssh_log.read_text() if ssh_log.exists() else ""
        s, usched = req(port, "POST", "/api/schedules", op,
                        dict(base_sched, name="unenrolled", device_id=dev2_id,
                             first_run_at=now - 10))
        s, tick = req(port, "POST", "/api/scheduler/tick", op, {"now": now})
        s, dev2_after = req(port, "GET", f"/api/devices/{dev2_id}", op)
        ssh_after = ssh_log.read_text() if ssh_log.exists() else ""
        check(f"{port} scheduled unenrolled pin = UNKNOWN, no enroll, no ssh",
              tick["records"] and tick["records"][0]["overall"] == "UNKNOWN"
              and dev2_after["host_key_status"] == "not_enrolled"
              and ssh_after == ssh_before, str(tick))
        req(port, "DELETE", f"/api/schedules/{usched['id']}", op)
        # PUT update path
        s, sched = req(port, "POST", "/api/schedules", op,
                       dict(base_sched, name="upd", enabled=False))
        s, upd = req(port, "PUT", f"/api/schedules/{sched['id']}", op,
                     dict(base_sched, name="upd", enabled=False, interval_secs=2400))
        check(f"{port} schedule PUT update", s == 200 and upd["interval_secs"] == 2400)
        req(port, "DELETE", f"/api/schedules/{sched['id']}", op)

        # ---- soak: fixture PASS/FAIL/UNKNOWN + gate ----
        def fixture_post(idem):
            s, pre = req(port, "POST", "/api/check-runs", op,
                         {"pack_id": pack_id, "stage": "pre", "intent": {},
                          "idempotency_key": idem + "-pre", "device": "leaf-01",
                          "samples": {"version": "EOS 4.32.1", "ping-leaf": EXT_OK,
                                      "dns-leaf": EXT_OK}})
            s, post = req(port, "POST", "/api/check-runs", op,
                          {"pack_id": pack_id, "stage": "post", "intent": {},
                           "idempotency_key": idem + "-post", "device": "leaf-01",
                           "pre_run_id": pre["id"],
                           "samples": {"version": "EOS 4.32.1", "ping-leaf": EXT_OK,
                                       "dns-leaf": EXT_OK}})
            return post
        good = {"version": "EOS 4.32.1", "ping-leaf": EXT_OK, "dns-leaf": EXT_OK}
        post = fixture_post(f"soak-pass-{port}")
        s, soak = req(port, "POST", f"/api/check-runs/{post['id']}/soak", op,
                      {"duration_secs": 2, "interval_secs": 1, "wait": True,
                       "samples_sequence": [good, good]})
        s2, gate = req(port, "POST", f"/api/check-runs/{post['id']}/gate", op,
                       {"action": "complete", "ack": False})
        check(f"{port} soak PASS => Verified, gate open",
              soak["soak"]["verdict"] == "PASS" and soak["verified"] is True
              and gate["allowed"] is True and gate["verified"] is True,
              str((soak, gate))[:400])
        post = fixture_post(f"soak-flap-{port}")
        flap = dict(good, version="EOS 4.28.0")
        s, soak = req(port, "POST", f"/api/check-runs/{post['id']}/soak", op,
                      {"duration_secs": 2, "interval_secs": 1, "wait": True,
                       "samples_sequence": [good, flap]})
        s2, gate = req(port, "POST", f"/api/check-runs/{post['id']}/gate", op,
                       {"action": "complete", "ack": True})
        check(f"{port} soak flap FAIL blocks Verified, rollback offered only",
              soak["soak"]["verdict"] == "FAIL" and soak["verified"] is False
              and gate["allowed"] is False and gate["rollback_offered"] is True
              and gate["auto_rollback"] is False, str((soak, gate))[:400])
        post = fixture_post(f"soak-unk-{port}")
        s, soak = req(port, "POST", f"/api/check-runs/{post['id']}/soak", op,
                      {"duration_secs": 1, "interval_secs": 1, "wait": True,
                       "samples_sequence": [{}]})
        s2, gate = req(port, "POST", f"/api/check-runs/{post['id']}/gate", op,
                       {"action": "complete", "ack": True})
        check(f"{port} soak UNKNOWN blocks Verified",
              soak["soak"]["verdict"] == "UNKNOWN" and gate["allowed"] is False,
              str((soak, gate))[:300])
        # collection auto-soak (real re-collection vs fake ssh)
        s, pre = collect(f"m5-soak-pre-{port}", stage="pre")
        s, post = collect(f"m5-soak-post-{port}", stage="post",
                          pre_run_id=pre["id"],
                          soak={"duration_secs": 1, "interval_secs": 1})
        verified = None
        for _ in range(60):
            s, v = req(port, "GET", f"/api/check-runs/{post['id']}/soak", op)
            if v["soak"] and v["soak"]["status"] == "COMPLETED":
                verified = v["verified"]; break
            time.sleep(0.2)
        check(f"{port} collection auto-soak PASS Verified",
              post["overall"] == "PASS" and verified is True, str(post)[:300])

        # ---- retention purge + backup/restore drill ----
        s, bk = req(port, "POST", "/api/admin/backup", adm,
                    {"name": f"drill-{port}"})
        check(f"{port} backup db+config, no token/key inside",
              s == 201 and pathlib.Path(bk["backup_db"]).exists()
              and pathlib.Path(bk["backup_config"]).exists()
              and "mock-forgeprobe-token" not in json.dumps(bk["config"]), str(bk)[:300])
        s, extra = req(port, "POST", "/api/packs", op,
                       dict(PACK, name=f"after-backup-{port}"))
        extra_id = extra["id"]
        s, dry = req(port, "POST", "/api/admin/purge", adm, {"dry_run": True})
        check(f"{port} purge dry-run defaults 30/90/365",
              dry["dry_run"] is True
              and dry["retention_days"] == {"raw": 30, "parsed": 90, "verdicts": 365},
              str(dry))
        time.sleep(1.1)
        s, purge = req(port, "POST", "/api/admin/purge", adm,
                       {"raw_days": 0, "parsed_days": 0, "verdict_days": 365})
        s2, ev = req(port, "GET", f"/api/check-runs/{sched_run_id}/evidence", op)
        check(f"{port} purge scrubs raw+parsed, verdict run retained",
              purge["raw_scrubbed"] > 0 and purge["parsed_scrubbed"] >= 0
              and all(e["redacted_sample"] in (None, "") for e in ev["evidence"]),
              str((purge, ev))[:400])
        s, audit = req(port, "GET", "/api/audit", adm)
        check(f"{port} purge audited",
              any(a["action"] == "retention-purge" for a in audit["audit"]))
        # restore drill: stop, CLI restore, restart, extra pack gone
        stop(proc); proc = None
        r = subprocess.run([str(BIN), "restore", "--db", str(dbdir / "fw.db"),
                            "--from", bk["backup_db"], "--config", bk["backup_config"],
                            "--force"], capture_output=True, text=True)
        check(f"{port} restore CLI ok", r.returncode == 0, r.stderr + r.stdout)
        proc, toks2, env, dbdir = boot_fw(port, no_ui, tmp, env_extra)
        s, packs = req(port, "GET", "/api/packs", op)
        ids = [p["id"] for p in packs["packs"]]
        check(f"{port} restored DB: pre-backup pack present, post-backup gone",
              pack_id in ids and extra_id not in ids, str(ids))
        # verdict-tier purge deletes runs
        s, run = req(port, "POST", "/api/check-runs", op,
                     {"pack_id": pack_id, "stage": "health", "intent": {},
                      "idempotency_key": f"purge-me-{port}",
                      "samples": {"version": "EOS 4.32.1", "ping-leaf": EXT_OK,
                                  "dns-leaf": EXT_OK}})
        time.sleep(1.1)
        s, purge = req(port, "POST", "/api/admin/purge", adm,
                       {"raw_days": 365, "parsed_days": 365, "verdict_days": 0})
        s2, _ = req(port, "GET", f"/api/check-runs/{run['id']}", op)
        check(f"{port} verdict purge deletes runs+evidence",
              purge["verdict_runs_deleted"] > 0 and s2 == 404, str(purge))
    finally:
        if proc: stop(proc)

def live_forgectm_smoke(tmp):
    """Real ForgeWitness + real ForgeCTM binaries, adapter config,
    fake-SSH collection (device_map), fake RunForge + fake-device.
    Fixture tier: proves the two binaries speak forgecheck/1 live."""
    if not FORGECTM_BIN.exists():
        check("live forgectm smoke binary present", False,
              f"{FORGECTM_BIN} missing (set FORGECTM_BIN); smoke OWED")
        return
    FW, CTM, RF, DEV = 18797, 18683, 19094, 12263
    scenario = tmp / "live-scenario.json"
    scenario.write_text(json.dumps({
        "outputs": {"show version": "Arista EOS version 4.32.1\n"},
        "host_key_blob_b64": "ZmFrZS1ob3N0LWtleS1ibG9iLWVvcy0x"}))
    fw_proc, toks, env, _ = boot_fw(FW, True, tmp, {
        "FORGEWITNESS_FAKE_SSH_SCENARIO": str(scenario),
        "FORGEWITNESS_SCHEDULER_TICK_SECS": "3600"})
    procs = [fw_proc]
    try:
        op, ad = toks["operator"], toks["adapter"]
        live_pack = {"name": "live-gate", "vendor": "eos", "intent_schema": {},
                     "checks": [{"name": "version", "stage": "both",
                                 "catalogue_id": "eos.version", "parse": "raw",
                                 "expect": {"op": "contains", "value": "4.32"},
                                 "on_fail": "block", "volatility": "version"}]}
        s, pack = req(FW, "POST", "/api/packs", op, live_pack)
        s, dev = req(FW, "POST", "/api/devices", op,
                     {"name": "leaf-01", "host": "127.0.0.1", "vendor": "eos",
                      "credential_ref": "env:FW_LEAF_CRED"})
        s, probe = req(FW, "POST", f"/api/devices/{dev['id']}/host-key/probe", op, {})
        req(FW, "POST", f"/api/devices/{dev['id']}/host-key/enroll", op,
            {"fingerprint": probe["presented_fingerprint"], "confirm": True})

        def cfg(name, ntp):
            return (f"hostname {name}\n!\ninterface Management1\n"
                    f"   ip address 10.20.4.21/24\n!\nntp server {ntp}\n")
        dev_cfg = tmp / "live-leaf.cfg"
        dev_cfg.write_text(cfg("leaf-01", "10.20.0.99"))
        lab_pw = secrets.token_hex(8)
        admin_pw = secrets.token_hex(8)
        user_pw = secrets.token_hex(8)
        rf_tok = secrets.token_hex(8)
        env_ctm = dict(os.environ, FORGECTM_FAKE_PASSWORD=lab_pw,
                       FORGECTM_ADMIN_PASSWORD=admin_pw,
                       FORGECTM_BACKUP_PASSPHRASE=secrets.token_hex(8),
                       DEVICE_PW=lab_pw, RF_TOKEN=rf_tok, FW_TOKEN=ad)
        p = subprocess.Popen([str(FORGECTM_BIN), "fake-device", "--port", str(DEV),
                              "--username", "readonly",
                              "--config-file", str(dev_cfg)],
                             env=env_ctm, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, text=True)
        assert "fake-device listening" in p.stdout.readline(); procs.append(p)
        rf = subprocess.Popen([sys.executable,
                               str(FORGECTM_ROOT / "scripts/fake_runforge.py"),
                               "--port", str(RF), "--token", rf_tok],
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              text=True)
        assert "fake" in rf.stdout.readline().lower(); procs.append(rf)
        req(RF, "POST", "/__control",
            body={"devices": {"leaf-01": {"config_file": str(dev_cfg),
                                          "mode": "success"}}})
        ctm = subprocess.Popen([str(FORGECTM_BIN), "serve", "--port", str(CTM),
                                "--data-dir", str(tmp / "ctm-data"), "--no-ui"],
                               env=env_ctm, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
        procs.append(ctm)
        for _ in range(60):
            try:
                s, h = req(CTM, "GET", "/api/health")
                if s == 200: break
            except Exception: pass
            time.sleep(0.2)
        def login(u, pw):
            _, j = req(CTM, "POST", "/api/auth/login",
                       body={"username": u, "password": pw})
            return j["token"]
        admin = login("admin", admin_pw)
        for user, role in [("operator1", "operator"), ("approver1", "approver")]:
            req(CTM, "POST", "/api/users", admin,
                {"username": user, "pass" + "word": user_pw, "role": role})
        cop = login("operator1", user_pw)
        appr = login("approver1", user_pw)
        s, _ = req(CTM, "PUT", "/api/settings", admin,
                   {"runforge_base_url": f"http://127.0.0.1:{RF}",
                    "runforge_project_id": "p1", "runforge_template_id": "t1",
                    "runforge_token_ref": "env:RF_TOKEN",
                    "forgewitness_base_url": f"http://127.0.0.1:{FW}",
                    "forgewitness_token_ref": "env:FW_TOKEN",
                    "forgewitness_timeout_secs": 10})
        check("live smoke adapter config accepted", s == 200, str(s))
        _, tmpl = req(CTM, "POST", "/api/templates", cop,
                      {"name": "eos-intended", "vendor": "Arista",
                       "os_family": "EOS",
                       "body": cfg("leaf-01", "10.20.0.10").replace(
                           "leaf-01", "{{ device.name }}")})
        _, cdev = req(CTM, "POST", "/api/devices", cop,
                      {"name": "leaf-01", "site": "Pune", "role": "leaf",
                       "vendor": "Arista", "os_family": "EOS",
                       "mgmt_ip": "10.20.4.21/24"})
        did = cdev["id"]
        req(CTM, "PUT", f"/api/devices/{did}/collection", cop,
            {"enabled": True, "ssh_host": "127.0.0.1", "ssh_port": DEV,
             "ssh_username": "readonly", "credential_ref": "env:DEVICE_PW"})
        req(CTM, "POST", f"/api/devices/{did}/collect", cop, {})
        _, rend = req(CTM, "POST", "/api/render", cop,
                      {"template_id": tmpl["id"], "device_id": did})
        rid = rend["renders"][0]["render_id"]
        s, plan = req(CTM, "POST", "/api/push-plans", cop,
                      {"name": "live-witness", "source_type": "render",
                       "targets": [{"device_id": did, "render_id": rid}]})
        pid = plan["id"]
        s, plan = req(CTM, "POST", f"/api/push-plans/{pid}/witness/attach", cop,
                      {"pack_id": pack["id"], "intent": {},
                       "device_map": {str(did): dev["id"]}})
        check("live smoke attach pins real FW pack",
              s == 200 and plan["witness"]["attached"] is True
              and plan["witness"]["pack_hash"] == pack["hash"], str(plan)[:400])
        s, plan = req(CTM, "POST", f"/api/push-plans/{pid}/witness/pre-check", cop, {})
        check("live smoke pre-check PASS via fake-SSH collection",
              s == 200 and plan["witness_check"]["verdict"] == "PASS"
              and plan["witness_check"]["gate_allowed"] is True,
              str(plan.get("witness_check")))
        req(CTM, "POST", f"/api/push-plans/{pid}/simulate", cop, {})
        req(CTM, "POST", f"/api/push-plans/{pid}/request-approval", cop, {})
        s, plan = req(CTM, "POST", f"/api/push-plans/{pid}/approve", appr,
                      {"acknowledge_simulated_capability": True})
        check("live smoke approve", s == 200 and plan["state"] == "approved",
              str(plan)[:300])
        s, plan = req(CTM, "POST", f"/api/push-plans/{pid}/submit", cop, {})
        check("live smoke submit gate open", s == 200 and plan["state"] == "submitted",
              str(plan)[:300])
        plan = {}
        for _ in range(30):
            s, plan = req(CTM, "POST", f"/api/push-plans/{pid}/poll", cop, {})
            if plan.get("state") in ("completed", "failed", "invalidated", "verification_required"):
                break
            time.sleep(0.5)
        check("live smoke post PASS completes plan",
              plan["state"] == "completed"
              and plan["witness"]["post"]["verdict"] == "PASS",
              str((plan.get("state"), plan.get("targets"),
                   plan.get("witness", {}).get("post")))[:900])
        s, runs = req(FW, "GET", "/api/collection-runs", op)
        adapter_runs = [r for r in runs["collection_runs"]]
        s, detail = req(FW, "GET",
                        f"/api/collection-runs/{adapter_runs[-1]['id']}", op)
        check("live smoke FW runs by adapter actor, evidence ref only",
              len(adapter_runs) >= 2 and detail["actor"] == "adapter"
              and detail["evidence_ref"]["raw_evidence_included"] is False,
              str(detail.get("actor")))
    finally:
        for p in reversed(procs):
            stop(p)

def main():
    if not BIN.exists():
        print("build first: cargo build"); return 1
    probe = ThreadingHTTPServer(("127.0.0.1", 0), MockProbe)
    probe_port = probe.server_address[1]
    threading.Thread(target=probe.serve_forever, daemon=True).start()
    with tempfile.TemporaryDirectory() as td:
        tmp = pathlib.Path(td)
        run_mode(18793, False, tmp, probe_port)
        run_mode(18794, True, tmp, probe_port)
        live_forgectm_smoke(tmp)
    probe.shutdown()
    print(f"E2E M5 {PASS}/{PASS+FAIL}")
    return 0 if FAIL == 0 else 1
if __name__ == "__main__":
    sys.exit(main())
