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

## Status: M4, mock/fixture/fake-SSH proven (no real device yet)

| Milestone | Scope | Status |
|---|---|---|
| M1 | Engine, command catalogue, packs, Raw/TextFSM, sample test, verdict algebra, evidence, `forgecheck/1` contract, GUI + API | **Built, public** (0.1.0) |
| M2 | Read-only SSH collection, device registry, pinned host keys, snapshots, compare | **Built** (0.2.0, fake-SSH labelled) |
| M3 | Whole-router seeded packs (BGP/MP-BGP/OSPF/IPsec/GRE/health/management), Junos+FortiOS catalogue, YAML authoring, TextFSM parity corpus | **Built** (0.3.0, fixture/fake-SSH labelled); lab packet capture still owed |
| M4 | ForgeCTM adapter: pack pinned into approval, pre/post gates, scoped adapter actor | **Built** (0.4.0, mock/fixture-labelled; ForgeCTM side in forgectm 0.6.0) |
| M5 | Scheduled deep checks, ForgeProbe external tests, upgrade soak | Gated |

**Honesty label: M4 is proven against a mock ForgeCTM client scenario (`scripts/e2e_m4.py`), fixture outputs and a fake
`ssh` shim only.** Collection runs catalogue commands over SSH with
pinned host keys, but every test so far used scripted fake
EOS/IOS-XE/Junos/FortiOS outputs (`fixtures/whole-router/`, not
claimed byte-exact vendor output) — no real device has been
contacted. Packet capture was attempted in the build environment
and denied (CAP_NET_RAW dropped); see
[CAPTURE-LOG.md](CAPTURE-LOG.md). Real-device claims need lab
packet capture, which remains owed. Design: [docs/plan-v2.2.md](docs/plan-v2.2.md), agreed 3/3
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

## What M1+M2+M3+M4 have

- **ForgeCTM adapter (M4)**: scoped `adapter` service actor —
  create/read **own** runs, evaluate gates, evidence refs only;
  cannot publish packs, read raw evidence, enroll host keys, write
  devices, or ack warnings (ack is operator/admin, bound to
  ForgeCTM approver/SoD roles, E1). Gate endpoint
  `POST /api/check-runs/{id}/gate {action: submit|complete, ack}`
  returns the full E1 decision (allowed / requires_ack /
  rollback_offered-never-auto / stale-pre = UNKNOWN). Run docs
  carry `pack_version`, approval pin with pack version, and
  `evidence_ref` (links only, no credentials, no raw evidence).
  Adapter contract accepts `intent_snapshot` (alias of `intent`)
  and pins `pack_version` (mismatch = 409). Idempotent run create:
  retry replays, no duplicate device hit. `forgecheck/1` unchanged
  except additive fields. ForgeCTM side (attach/pre/post gates,
  detach escape) lives in forgectm 0.6.0,
  `docs/FORGEWITNESS-ADAPTER.md` there; both sides are
  mock/fixture-tested, not yet against each other live or a real
  device.

- **Command catalogue**: 91 catalogue-only commands across EOS,
  IOS-XE, Junos (`show …`) and FortiOS (`get …`/`show …`): BGP peers
  + prefixes received/sent, MP-BGP address families, OSPF
  neighbours/routes, default route, IPsec SA + encrypt/decrypt
  counters, GRE tunnel + counters, interfaces up/up + errors,
  health CPU/memory, management NTP/SNMP/syslog/SSH, VLAN, version.
  One secret-bearing config command per vendor is catalogued but
  denied. Typed parameters only; there is no free-form command
  field anywhere in API or GUI.
- **Seeded whole-router packs (M3)**: one built-in pack per vendor
  (22 checks, groups interfaces/BGP/MP-BGP/OSPF/routing/IPsec/GRE/
  health/management), listed at `GET /api/packs/seeded`, seeded
  idempotently via `POST /api/packs/seeded/{vendor}` or the GUI.
  Each check carries a `service`; a run's `configured_services`
  selector auto-includes only configured services — the rest are
  NOT APPLICABLE with reason/source/timestamp, never PASS, and a
  stale selector source is UNKNOWN. Applicable in pre but
  N/A in post compares as FAIL (service vanished).
- **YAML authoring (M3)**: `POST /api/packs/import-yaml` /
  `validate-yaml` (`{"yaml": "…"}`) and
  `GET /api/packs/{id}/export-yaml`, plus GUI import/export and a
  form editor (catalogue picker + expectation builder, JSON view
  kept). YAML uses `yaml_serde` (the maintained serde_yaml fork,
  from the local registry) into the same pack model, so YAML goes
  through identical validation — free-form commands and
  secret-deny catalogue ids are rejected exactly as in JSON.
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

- **Device registry (M2)**: CRUD API + GUI (name, host, port, vendor,
  credential reference, host-key fingerprint/status). Host is a
  hostname/IP literal only — ssh-option injection (`-oProxyCommand=…`)
  is rejected. Changing host/port resets the pinned key.
- **Host-key pinning (M2)**: explicit audited operator enrollment of a
  SHA256 fingerprint (`POST /api/devices/{id}/host-key/enroll`,
  `confirm:true`, operator/admin only — adapter/viewer/scheduled can
  never enroll). A read-only probe shows the presented fingerprint
  and enrolls nothing. **No auto-TOFU anywhere.** Collection probes
  the presented key pre-auth (`ssh-keyscan`), compares to the pin,
  and refuses before any auth attempt on mismatch or missing pin.
- **SSH transport (M2)**: system OpenSSH client with strict options
  (`StrictHostKeyChecking=yes`, per-session pinned known_hosts,
  `GlobalKnownHostsFile=/dev/null`, no forwarding/agent/X11, bounded
  connect/command timeouts, command as one argv element, no local
  shell). russh exists in the local registry but would pull an async
  runtime into this synchronous binary; OpenSSH is the audited,
  replaceable choice. Test override: `FORGEWITNESS_SSH_BIN` /
  `FORGEWITNESS_SSH_KEYSCAN_BIN` (fake shims in `scripts/`).
  Catalogue pagination exception is applied in collection (M3):
  the per-vendor session-setup (`terminal length 0` EOS/IOS-XE,
  `set cli screen-length 0` Junos; FortiOS has no read-only
  per-session toggle, honestly none) precedes the catalogue
  command in the same SSH session and is audited
  (`session_setup=…`). It comes only from the catalogue, never
  from user input. Multi-line exec behaviour on real devices is
  vendor-dependent and lab verification is still owed.
- **Credentials by reference (M2)**: `env:NAME`, `file:/abs/path`, or
  `vault:path` (resolved under `FORGEWITNESS_VAULT_DIR` when mounted,
  otherwise explicitly unresolved). Material is JSON
  `{username,password|identity_file}` or `username:password`, resolved
  in memory only, handed to ssh via child-env `SSH_ASKPASS` (never
  argv/disk), scrubbed from output, never stored/logged/in evidence.
  Auth failure = UNKNOWN. Per-credential circuit breaker: bounded
  failures (default 3) → cooldown (default 300s), visible at
  `GET /api/credentials/state`, admin reset; while open, no ssh is
  attempted at all.
- **Collection runs + snapshots + compare (M2)**:
  `POST /api/collection-runs` executes pack checks over SSH
  (idempotent, async or `wait:true`), bounded convergence polling
  (`convergence.timeout_secs/poll_interval_ms`) with cancel
  (`POST /api/collection-runs/{id}/cancel`, in-flight ssh killed).
  Each run stores a snapshot reusing M1 redacted + AES-256-GCM
  encrypted evidence. `POST /api/snapshots/compare` and
  `GET /api/check-runs/{id}/compare` return Pre | Expected | Post
  rows with transition verdicts (applicable→N/A = FAIL, both N/A =
  NOT_APPLICABLE, post UNKNOWN = UNKNOWN); GUI has the compare table.
- **GUI + full API**: one Rust binary, `serve` (GUI+API) or
  `serve --no-ui` (API only, loses nothing), SQLite, loopback
  by default.

## TextFSM honesty

The textfsm-rust crate was not in the local registry, so this ships
a constrained own subset (Value Filldown/List/Required, Start
rules, Record/Next/NoRecord, Python-reference EOF pending-record
semantics). Unsupported template features are rejected at publish,
never discovered at runtime; input-size, template-size, row-count
and parse-time limits are enforced and tested.

M3 adds a parity fixture corpus (`fixtures/parity/cases.json`:
13 vendor sample outputs × templates → expected tables, with
explicit `[]` vs `[""]` normalization) enforced by `cargo test`,
plus `scripts/parity_diff.py`, a differential runner against the
Python `textfsm` reference. Python textfsm is an optional test
dependency — not bundled, never auto-installed; when it is not
importable the script reports the differential OWED (exit 2)
instead of passing silently. In the M3 build environment the
differential ran 13/13 against Python textfsm 2.1.2. Parity is
**not** proven against the ntc-templates corpus or real vendor
output; that gate (plan A7) must pass before any real-device claim.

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

M2 collection, step by step (GUI Devices section does the same):
1. Put the device credential in your vault/env — reference only in
   ForgeWitness, e.g. `export FW_LEAF1_CRED='{"username":"netops","password":"..."}'`
   (from your vault, never committed).
2. Create the device: `POST /api/devices`
   `{"name":"leaf1","host":"10.0.0.5","port":22,"vendor":"eos","credential_ref":"env:FW_LEAF1_CRED"}`.
3. Verify the host key out-of-band, probe to see what the device
   presents (`POST /api/devices/{id}/host-key/probe`), then enroll
   explicitly: `POST /api/devices/{id}/host-key/enroll`
   `{"fingerprint":"SHA256:...","confirm":true}`.
4. Publish a pack, then collect:
   `POST /api/collection-runs` `{"device_id":"...","pack_id":"...",
   "stage":"pre","intent":{...},"idempotency_key":"...","wait":true}`.
5. After the change, collect `stage:"post"` with `pre_run_id`, then
   `POST /api/snapshots/compare` for the Pre | Expected | Post table.

## Test

```bash
cargo test                      # 32/32 (M1 9 + M2 10 + M3 8 + M4 5)
python3 scripts/e2e_m1.py       # 54/54, both serve and --no-ui
python3 scripts/e2e_m2.py       # 102/102, both serve and --no-ui, fake ssh
python3 scripts/e2e_m3.py       # 60/60, both serve and --no-ui, fake ssh
python3 scripts/e2e_m4.py       # 44/44, mock ForgeCTM adapter client, both modes
python3 scripts/parity_diff.py  # optional: needs python textfsm, else OWED
python3 scripts/hooks/check.py  # credential scan
```

E2E proves, among other things: injection rejection, pack
publish/hash, Raw + TextFSM sample verdicts, warning-ack gate,
idempotent run replay, zero-applicable = UNKNOWN, stale N/A =
UNKNOWN, and a planted secret absent from database/WAL bytes.
M3 E2E additionally proves: seeded whole-router packs for all four
vendors, healthy PASS and degraded FAIL (BGP/OSPF/default-route/
IPsec counters/CPU) via fake-SSH collection for EOS+Junos+FortiOS,
selector NOT APPLICABLE (never PASS) and applicable→N/A compare
FAIL, pagination session-setup in ssh argv and audit, and YAML
export→validate→import hash stability with free-form/secret-deny
rejection. M2 E2E additionally proves, against the fake ssh shim: no collection
before enrollment and probe-enrolls-nothing (no TOFU), host-key
mismatch refuses with ssh never invoked (shim invocation log), auth
failure = UNKNOWN with circuit breaker opening and blocking further
ssh, EOS + IOS-XE collection PASS, post FAIL, Pre|Expected|Post
compare transitions, convergence polling, cancel, and credential
value + device secret absent from database/WAL bytes.

## Never in this tool

No config push, no upgrade execution, no auto-rollback, no
auto-ticket, no scheduled apply, no free-form commands. Failure
offers rollback; a human decides, under ForgeCTM approval.
