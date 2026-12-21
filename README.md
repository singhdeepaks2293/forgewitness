# ForgeWitness

Owner: Deepak Singh · Contributor: Muse · License: Apache-2.0

**ForgeWitness answers one question with evidence: "Is the router
really in the state we intended?"**

An engineer writes a *check pack* once: intent variables (VLAN id,
BGP peer, minimum prefixes…), checks that use commands from a
curated catalogue — never free-typed commands — and expectations
over the output, parsed as Raw text or as a TextFSM table.
ForgeWitness runs the pack before a change (pre-check), after it
(post-check), or any time (health), snapshots the state, compares
pre vs post, and stores redacted, encrypted evidence with a
verdict: **PASS / FAIL / UNKNOWN**. UNKNOWN never counts as pass.

```text
ForgeSoT ──intent values──┐
molecule-new ──services───┤
                          ▼
ForgeCTM ──adapter──► ForgeWitness ──read-only catalogue commands──► device
                          │  packs · Raw/TextFSM · snapshots · compare
RunForge executes         │  evidence · verdict (PASS/FAIL/UNKNOWN)
the change                └──► ForgeProbe external tests (ping/DNS/HTTP)
```

ForgeWitness is a **verification authority, not an execution
authority**: it never pushes config, never auto-rollbacks, never
auto-raises tickets. RunForge executes changes, ForgeCTM owns
approval, ForgeSoT owns intent, ForgeProbe owns monitoring.

## Status: M1, fixture only

| Milestone | Scope | Status |
|---|---|---|
| M1 | Engine, command catalogue, packs, Raw/TextFSM, sample test, verdict algebra, evidence, `forgecheck/1` contract, GUI + API | **Built, public** |
| M2 | Read-only SSH collection, snapshots, compare | Gated |
| M3 | Whole-router packs (BGP/MP-BGP/OSPF/IPsec/GRE), vendor coverage, lab packet capture | Gated |
| M4 | ForgeCTM adapter: pack pinned into approval, pre/post gates | Gated |
| M5 | Scheduled deep checks, ForgeProbe external tests, upgrade soak | Gated |

**Honesty label: M1 is fixture only.** No device contact, no SSH.
Sample outputs are fake. Real-device claims need M2/M3 lab packet
capture. Design: [docs/plan-v2.2.md](docs/plan-v2.2.md), agreed 3/3
(Muse + Qwen4-Max + ChatGPT). Wire contract `forgecheck/1` is
name-independent by design. (Name history: ForgeCheck and
ForgeAttest both turned out to be taken; renamed ForgeWitness
before first public push, 2026-12-21.)

## How a check works

```text
intent:  vlan_id=15, vlan_name=ULL, trunk=Ethernet1/1

pre-check   show vlan id 15        → Raw: not-contains "ULL"
post-check  show vlan id 15        → TextFSM: row name=ULL, status=active
post-check  show interfaces trunk  → TextFSM: allowed_vlans contains 15
upgrade     snapshot pre + post    → every service state same,
                                     only version changes
```

Whole-router packs auto-include only configured services
(BGP peers + prefixes received/sent, MP-BGP address families,
OSPF neighbours/routes, default route, IPsec SA + counters,
GRE tunnel + counters, interfaces, health, management…).
A service that is not configured is **NOT APPLICABLE** — never
counted as PASS. A service present in pre but gone in post is
FAIL/UNKNOWN, never silently N/A.

## What M1 has

- **Command catalogue**: 16 seeded EOS + IOS-XE show commands
  (BGP, OSPF, interface, VLAN, version, default route).
  Secret-bearing running-config commands are catalogued but denied.
  There is no free-form command field anywhere in API or GUI.
- **Injection safety**: typed parameters (IP/int/interface/enum/
  string), validation after intent values are filled in; `;`, `|`,
  newline, shell escapes and config words are rejected, including
  inside intent variables.
- **Check packs**: publish = version + hash; the hash pins the
  catalogue and engine/template versions. Typed intent schema,
  defaults visible in evidence.
- **Engine**: Raw contains / not-contains / regex; TextFSM
  row/field/count/set; compare same-as-pre, ≥pre, within-%,
  no-new, traffic-vs-error counters with reboot-reset detection.
  Field volatility classes (identity / state / version / counter /
  volatile) stop uptimes and counters false-failing every run.
- **Verdict algebra**: per check PASS/FAIL/UNKNOWN/NOT_APPLICABLE;
  PASS_WITH_WARNINGS exists only at run level and completes a gate
  only with audited acknowledgement. Zero applicable checks =
  UNKNOWN. Stale N/A justification = UNKNOWN. Adapter down =
  UNKNOWN, gate closed, no silent fallback.
- **Evidence**: secrets redacted in memory before anything is
  stored (database, WAL, logs, parsed tables), then AES-256-GCM
  encrypted. Key from env/file reference, never beside the
  database; no key = runs refused (fail closed). Retention
  defaults: raw 30d, parsed 90d, verdicts 365d. Evidence is
  content-hashed and immutable by reference.
- **Contract `forgecheck/1`**: packs CRUD/validate/test-sample,
  check-runs (idempotent create, get, compare, evidence, cancel,
  gate), approval pin (pack hash, intent hash, pre-run id +
  freshness TTL, device, correlation), run lifecycle. OpenAPI at
  `/api/openapi.json`.
- **Auth/RBAC**: admin / operator / viewer / adapter. The adapter
  machine actor can create and read runs but cannot publish packs
  or read raw evidence. Audit log with actor on every mutation.
  Host/Origin rebinding + CSRF defence.
- **GUI + full API**: one Rust binary, `serve` (GUI+API) or
  `serve --no-ui` (API only, loses nothing), SQLite, loopback
  by default.

## TextFSM honesty

The textfsm-rust crate was not in the local registry, so M1 ships
a constrained own subset (Value Filldown/List/Required, Start
rules, Record). Unsupported template features are rejected at
publish, never discovered at runtime. Parity is proven only
against M1 fixture tables — **not** yet against the Python
reference / ntc-templates corpus. That parity gate (plan A7)
must pass before any real-device claim.

## Run it (step by step)

```bash
export PATH=$HOME/.cargo/bin:$PATH
cargo build --release

# 1. Make a user. Token comes from your env, never typed into files.
export FW_ADMIN_TOKEN=choose-a-long-token-here
./target/release/forgewitness user-add --users data/users.json \
  --name admin --role admin --token-env FW_ADMIN_TOKEN

# 2. Evidence key: 32 bytes hex, from your vault/env.
#    (This example generates a throwaway one for local trial.)
export FORGEWITNESS_EVIDENCE_KEY=$(python3 -c "import secrets;print(secrets.token_hex(32))")

# 3. Serve GUI+API on loopback.
./target/release/forgewitness serve --bind 127.0.0.1:8791 \
  --users data/users.json --db data/forgewitness.db
# Open http://127.0.0.1:8791 and log in with the token.
# API-only mode: add --no-ui
```

Key-file alternative:
`FORGEWITNESS_EVIDENCE_KEY_FILE=/path/outside/db/dir/key.hex`
(refused if the key file sits beside the database).

Try the seeded example pack in
[fixtures/sample-pack.json](fixtures/sample-pack.json) through
the GUI sample-test screen or `POST /api/packs/test-sample`.

## Test

```bash
cargo test                      # 9/9
python3 scripts/e2e_m1.py       # 54/54, both serve and --no-ui
python3 scripts/hooks/check.py  # credential scan
```

E2E proves, among other things: injection rejection, pack
publish/hash, Raw + TextFSM sample verdicts, warning-ack gate,
idempotent run replay, zero-applicable = UNKNOWN, stale N/A =
UNKNOWN, and a planted secret absent from database/WAL bytes.

## Never in this tool

No config push, no upgrade execution, no auto-rollback, no
auto-ticket, no scheduled apply, no free-form commands. Failure
offers rollback; a human decides, under ForgeCTM approval.
