#!/usr/bin/env python3
"""Fake `ssh-keyscan` shim for ForgeWitness M2 tests.

Reads the same scenario JSON as fake_ssh.py (env
FORGEWITNESS_FAKE_SSH_SCENARIO). Emits one known_hosts-style line:

  <host> ssh-ed25519 <base64 key blob from scenario "host_key_blob_b64">

Changing host_key_blob_b64 in the scenario simulates a changed /
spoofed host key: ForgeWitness computes the SHA256 fingerprint from
the blob and must refuse before auth when it differs from the pin.
Invocations are logged (argv only) to FORGEWITNESS_FAKE_SSH_LOG.
"""
import json, os, sys

def main():
    scenario = {}
    path = os.environ.get("FORGEWITNESS_FAKE_SSH_SCENARIO")
    if path and os.path.exists(path):
        with open(path) as f:
            scenario = json.load(f)
    log = os.environ.get("FORGEWITNESS_FAKE_SSH_LOG")
    if log:
        with open(log, "a") as f:
            f.write(json.dumps({"bin": "ssh-keyscan", "argv": sys.argv[1:]}) + "\n")
    if scenario.get("keyscan_fail"):
        print("connect: Connection refused", file=sys.stderr)
        return 1
    host = sys.argv[-1] if len(sys.argv) > 1 else "fake-host"
    blob = scenario.get("host_key_blob_b64", "ZmFrZS1ob3N0LWtleS1ibG9iLWVvcy0x")
    print(f"{host} ssh-ed25519 {blob}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
