# ForgeWitness M1 (fixture only)

Owner: Deepak Singh · Contributor: Muse

ForgeWitness checks: "is the router really in the state we intended?"
Engineer writes a check pack once. Each check uses a command from a
curated catalogue (never free-typed commands), parses output as Raw
text or TextFSM table, and compares with expected intent values.

**M1 honesty label: fixture only.** No device contact, no SSH, no
push, no deploy. Sample outputs are fake. Real-device claims need
M2/M3 lab packet capture. Plan: [docs/plan-v2.2.md](docs/plan-v2.2.md), 3/3 AGREE.
Wire contract: `forgecheck/1` (name-independent).
Renamed ForgeAttest -> ForgeWitness 2026-12-21 before first public
push: forgeattest.com already existed. Plan docs keep old name in
review history.

## What M1 has
- Command catalogue: 16 seeded EOS + IOS-XE show commands (BGP, OSPF,
  interface, VLAN, version, default route). Secret-bearing
  running-config commands are in the catalogue but denied.
- Typed parameters (IP/int/interface/enum/string). Injection attempts
  (`;`, `|`, newline, shell, config words) are rejected, including
  inside intent variables.
- Check packs: publish = version + hash. Hash pins catalogue and
  engine/template versions.
- Engine: Raw contains/not-contains/regex; TextFSM row/field/count;
  compare same-as-pre, >=pre, within-%, no-new, traffic vs error
  counters with reboot-reset detection.
- Verdicts PASS/FAIL/UNKNOWN/NOT_APPLICABLE per check;
  PASS_WITH_WARNINGS only at run level. Zero applicable checks =
  UNKNOWN. Stale N/A justification = UNKNOWN. Warnings complete a
  gate only with audited acknowledgement.
- Evidence: secrets redacted in memory before anything is stored,
  then AES-256-GCM encrypted. Key comes from env/file reference,
  never beside the database; no key = runs refused (fail closed).
  Retention defaults: raw 30d, parsed 90d, verdicts 365d.
- Auth/RBAC: admin/operator/viewer/adapter (machine actor: create
  and read runs, cannot publish packs, cannot read raw evidence).
  Audit log with actor. Host/Origin rebinding+CSRF defence.
- GUI + full API; `--no-ui` loses nothing. OpenAPI at
  `/api/openapi.json`.

## TextFSM honesty
The textfsm-rust crate was not in the local registry, so M1 ships a
constrained own subset (Value Filldown/List/Required, Start rules,
Record). Unsupported features are rejected at publish. Parity is
proven only against M1 fixture tables — **not** yet against the
Python reference / ntc-templates corpus. That parity gate (plan A7)
must pass before real-device claims.

## Run it (step by step)
```bash
export PATH=$HOME/.cargo/bin:$PATH
cargo build --release
# 1. make users (token from your env, never typed into files)
export FA_ADMIN_TOKEN=choose-a-long-token-here
./target/release/forgewitness user-add --users data/users.json \
  --name admin --role admin --token-env FA_ADMIN_TOKEN
# 2. evidence key: 32 bytes hex, from vault/env (example generates one)
export FORGEWITNESS_EVIDENCE_KEY=$(python3 -c "import secrets;print(secrets.token_hex(32))")
# 3. serve GUI+API on loopback
./target/release/forgewitness serve --bind 127.0.0.1:8791 \
  --users data/users.json --db data/forgewitness.db
# open http://127.0.0.1:8791 , login with token
# API-only mode: add --no-ui
```
Key file alternative: `FORGEWITNESS_EVIDENCE_KEY_FILE=/path/outside/db/dir/key.hex`
(refused if beside the DB).

## Test
```bash
cargo test
python3 scripts/e2e_m1.py   # both serve and --no-ui
python3 scripts/hooks/check.py
```

## Not in M1 (gated milestones)
M2 read-only SSH collection, M3 whole-router packs + lab capture,
M4 ForgeCTM adapter, M5 scheduled/ForgeProbe/soak. No auto-rollback,
no auto-ticket, ever, in this tool.
