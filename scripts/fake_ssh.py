#!/usr/bin/env python3
"""Fake `ssh` shim for ForgeWitness tests (M2/M3). NOT a real SSH client.

Behaviour is driven by a scenario JSON file whose path is in env
FORGEWITNESS_FAKE_SSH_SCENARIO (re-read on every invocation so tests can
change device state between pre and post runs):

  {"auth_fail": false, "delay_secs": 0,
   "outputs": {"show version": "Arista EOS ...", ...},
   "default_output": "..."}

Every invocation is appended as one JSON line (argv only, never env or
secrets) to env FORGEWITNESS_FAKE_SSH_LOG when set, so tests can prove
e.g. that a host-key mismatch refused before ssh was ever invoked.
The command is the last argv element, exactly as ForgeWitness passes a
catalogue-expanded command. Unknown commands exit 1 like a device CLI
error. Auth failure exits 255 with "Permission denied" on stderr,
mirroring OpenSSH.
"""
import json, os, sys, time

def main():
    scenario = {}
    path = os.environ.get("FORGEWITNESS_FAKE_SSH_SCENARIO")
    if path and os.path.exists(path):
        with open(path) as f:
            scenario = json.load(f)
    log = os.environ.get("FORGEWITNESS_FAKE_SSH_LOG")
    if log:
        with open(log, "a") as f:
            f.write(json.dumps({"bin": "ssh", "argv": sys.argv[1:]}) + "\n")
    delay = float(scenario.get("delay_secs", 0))
    if delay > 0:
        time.sleep(delay)
    if scenario.get("auth_fail"):
        print("Permission denied, please try again.", file=sys.stderr)
        return 255
    command = sys.argv[-1] if len(sys.argv) > 1 else ""
    # M3 catalogue session-setup (pagination) arrives newline-prefixed
    # in the same exec string; strip known setup lines, look up the
    # catalogue command. The full argv is in the log for audit tests.
    setups = {"terminal length 0", "set cli screen-length 0"}
    lines = [l for l in command.splitlines() if l.strip()]
    while lines and lines[0].strip() in setups:
        lines = lines[1:]
    command = "\n".join(lines)
    outputs = scenario.get("outputs", {})
    if command in outputs:
        sys.stdout.write(outputs[command])
        if not outputs[command].endswith("\n"):
            sys.stdout.write("\n")
        return 0
    if "default_output" in scenario:
        sys.stdout.write(scenario["default_output"])
        return 0
    print(f"% Invalid input detected at '^' marker: {command}", file=sys.stderr)
    return 1

if __name__ == "__main__":
    sys.exit(main())
