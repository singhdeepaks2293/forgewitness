# ForgeWitness plan v2.2 — separate intent-check tool + ForgeCTM adapter
(working name in v1 was ForgeCheck; final-name first choice ForgeWitness)

Status: FROZEN v2.2 for three-reviewer confirmation. v2.1 errata closes Qwen4-Max P0-A/P0-B (below, normative). v1 verdicts: Muse AGREE WITH CHANGES, Qwen4-Max AGREE WITH CHANGES (8 P0s), ChatGPT AGREE WITH CHANGES (adopted Qwen P0s with refinements). This v2 incorporates the full P0 union; amendments below are normative and override any conflicting v1 text retained for context.
Agreement on this plan authorizes NO code, NO device contact, NO push,
NO deploy, NO production use. Build starts only on owner say-so after
3/3 agreement on the same version.

## 0. Verified vs to-verify

Verified (existing, fixture/lab-labelled):
- ForgeCTM M1-M5 built and public: templates, read-only collection,
  encrypted backup, drift, compliance, push plans via RunForge with
  built-in pre/post gates, ZTP. No engineer-written custom checks.
- POC (fixture data only, controls driven): check editor, Raw/TextFSM,
  evidence screen, upgrade pre/post compare, whole-router pack with
  BGP + MP-BGP + OSPF + IPsec + GRE profile, 133 checks.
- Family pattern: one Rust binary, serve GUI+API / serve --no-ui
  API-only, SQLite, API-first, honest verified/simulated labels.

To verify (not claimed):
- Name "ForgeCheck" availability (search/trademark/npm/crates).
- TextFSM parsing approach in Rust (own engine vs crate) and parity
  with known TextFSM semantics on real vendor output.
- Read-only command grammar safety per vendor family.
- Real-device behaviour: needs lab packet capture before any
  device-support claim. Fixture/fake-SSH results stay labelled so.

## 1. Decision under review

Build intent-based pre/post checking as a SEPARATE standalone tool
(working name ForgeCheck) with a thin adapter inside ForgeCTM,
instead of building it inside ForgeCTM as a large M6.

Rationale: scope outgrew a push gate — whole-router health,
upgrade snapshot compare, scheduled checks, reuse by molecule-new
and a future orchestrator. Separate tool is reusable; ForgeCTM
stays middle layer (templates/drift/compliance/push plans).

Counter-argument reviewers must weigh: one more tool to deploy,
auth/vault sharing, contract versioning — the family glue problem.
Mitigation proposed: one binary, SQLite, secrets by reference only,
adapter optional (ForgeCTM built-in gates remain without it).

## 2. Scope

In scope:
- Check packs: versioned, hash-pinned, engineer-written intent checks.
- Per-check Raw (contains / not-contains / regex) or TextFSM parsing.
- Intent variables per device (from ForgeSoT or manual), thresholds,
  critical peers/prefixes/interfaces/services.
- Snapshot compare: pre vs post, service state same.
- Whole-router packs auto-including only configured services.
- Run modes: run-now health, pre/post change gate, scheduled.
- Evidence: command, raw output (redacted), parsed table,
  expected vs actual, verdict, retry history.
- ForgeCTM adapter: attach pack to push plan, gate submit/complete.

Out of scope / gated:
- No config push, no upgrade execution (RunForge only).
- No continuous monitoring/alerting replacement (ForgeProbe owns it;
  scheduled ForgeCheck is periodic deep check, not polling monitor).
- No auto-rollback, no auto-ticket: failure offers, human decides.
- No discovery/inventory ownership (molecule-new), no SoT ownership
  (ForgeSoT), no secret storage of its own (vault references only).

Never authorized by this plan: production device writes, autonomous
remediation, weakening ForgeCTM approval/SoD/hash gates.

## 3. Architecture

```text
ForgeSoT --intent values-->┐
molecule-new --services--->┤
                           v
ForgeCTM --adapter----> ForgeCheck --read-only SSH--> device
   |                       | packs, TextFSM/raw, snapshots,
   |                       | compare, evidence, verdict
RunForge executes          └----> ForgeProbe external tests
change/upgrade                    (ping/DNS/HTTP/port)
```

ForgeCheck: one Rust binary, `serve` / `serve --no-ui`, SQLite WAL,
loopback default, auth+RBAC on every API route except login,
actor in audit, OpenAPI. GUI is API client; --no-ui loses nothing.

## 4. Check model

Pack: name, version, hash, vendor/OS, role, groups, checks,
intent schema (typed variables + defaults + source).
Check: name, stage pre/post/both, group, selector (service
configured?), read-only command with intent variables, parse mode
raw|textfsm (per check; pack may mix), parser (built-in or custom
TextFSM template, versioned), expectation, on_fail block|warn,
poll interval + timeout for convergence, severity.

Expectation operators:
- Raw: contains, not-contains, regex.
- TextFSM: row exists / not exists, field =, !=, contains, >=, <=,
  row count, set same as pre (missing/extra listed).
- Compare: same as pre, >= pre, within % of pre, no new since pre,
  count same as pre, counter increasing (delta > 0).
Verdicts: PASS / FAIL / UNKNOWN / NOT APPLICABLE, distinct.
Parse failure, timeout, unsupported vendor, adapter down = UNKNOWN,
never PASS. Service not configured = NOT APPLICABLE, never PASS.
Block failure stops gate; warn continues with visible warning.

Authoring: GUI editor + YAML/API parity, test-against-sample before
publish (sample raw in, parsed table + verdict out), pack publish
mints version+hash; editing a published pack creates new version.

## 5. Whole-router seeded profile

Router running BGP + MP-BGP + OSPF + IPsec + GRE. Pack auto-includes
only configured services. Checks include:
- Interfaces: admin/oper up/up set, speed/duplex, MTU, errors/
  discards/flaps delta, tunnel interfaces up.
- BGP: per-peer Established, uptime/reset, prefixes RECEIVED and
  SENT per peer, accepted/installed, critical prefixes + next-hop,
  default route received if expected, BFD if configured.
- MP-BGP: per address-family (VPNv4/IPv6/EVPN) peer state and
  received/sent counts, VRF route counts, route-target sanity.
- OSPF: neighbours Full (2-Way only by design), none stuck
  ExStart/Exchange/Loading, LSDB, SPF delta, OSPF routes in RIB,
  default originated/received if expected.
- Default routes: 0.0.0.0/0 and ::/0 per VRF, source, next-hop,
  gateway reachability.
- IPsec: IKE SA, CHILD SA, peer/crypto, rekey remaining,
  encrypt/decrypt counters increasing, through-tunnel test.
- GRE: tunnel up, source/destination, keepalive, counters
  increasing, routes via tunnel, far-end ping, recursion check.
- Everything else: health (CPU/memory/temp/power/fans/crash/
  licence), switching, DHCP/NAT/QoS/ACL, AAA/NTP/DNS/SNMP/syslog/
  SSH/config-saved, ForgeProbe external ping/DNS/HTTP/port.
Summary first: N checks, PASS/FAIL/UNKNOWN/NOT APPLICABLE counts,
overall verdict; drill down group -> check -> raw+parsed evidence.
Honest limit stated in UI: proves configured service state +
external tests; an application needs its own service test.

## 6. Upgrade / change snapshot compare

Readiness pre-checks (config saved, backup, rollback image, flash,
image hash, HA synced, resource headroom, already-down services
flagged before change) -> baseline snapshot -> change executed by
RunForge -> convergence polling -> post snapshot -> compare ->
soak re-check (30-60 min: flaps, errors, crash logs) -> Verified
or rollback OFFERED (human decides; never automatic).
Only version should change on upgrade; every service state same,
or within engineer-set tolerance, or no worse than pre.

## 7. Execution safety (P0 area)

- Read-only only: command grammar per vendor family accepts
  show/display/get-style commands, rejects config/write/debug/
  reload/copy and shell escapes, pipes only from allowlist.
  Every command audited with actor, device, pack hash.
  This replaces ForgeCTM's current no-user-supplied-command rule
  for ForgeCheck only; ForgeCTM collection rule unchanged.
- Credentials by reference only (vault/env/file), never in pack,
  intent, evidence, logs, or API responses. Host-key pinned/TOFU,
  mismatch refuses before auth.
- Default-off per device, concurrency + rate limits, per-check
  timeout, bounded retries; failure never becomes empty/pass.
- Evidence is secret material: raw output redacted before storage
  where secret patterns match, encrypted at rest, operator+ role
  for raw content, retention policy, export audited.
- Scheduled runs are read-only deep checks with jitter and
  maintenance suppression; they never apply, ticket, or remediate.

## 8. ForgeCTM adapter contract

Versioned HTTP API, contract `forgecheck/1`:
- POST /api/check-runs {device, pack_id, pack_hash, intent_snapshot,
  stage: pre|post|health, correlation: push_plan_id}
- GET /api/check-runs/{id} -> verdict, counts, per-group rollup
- GET /api/check-runs/{id}/compare -> pre|expected|post rows
- GET /api/check-runs/{id}/evidence -> redacted evidence refs
- GET /api/packs, POST /api/packs/validate, POST /api/packs/test-sample
Adapter rules in ForgeCTM:
- Pack version+hash and intent snapshot pinned into push-plan
  approval; changing pack after approval invalidates plan.
- Pre-check block FAIL or UNKNOWN = submit refused.
- Post-check PASS required before plan state completed;
  FAIL/UNKNOWN = not verified, rollback offered, never auto.
- ForgeCheck unreachable/timeout = UNKNOWN, gate stays closed;
  no silent fallback to built-in-only verification when a pack
  was attached and approved.
- Evidence shown in ForgeCTM by reference/link; ForgeCheck remains
  evidence owner. Adapter optional: no pack attached = today's
  built-in gates only, labelled as such.

## 9. Other integrations (all optional, adapter-style)

- ForgeSoT: intent values per device; read-only.
- molecule-new: discovered services select pack groups; read-only.
- ForgeProbe: external service tests; ForgeCheck consumes verdicts.
- itsm-bridge: attach evidence summary to ticket on human action.
- Orchestrator/molecule: same check-run API as ForgeCTM adapter.

## 10. Milestones (each owner-gated, push only on say-so)

M1 Engine + packs: model, YAML/API, Raw/TextFSM, sample test,
   editor GUI, fake-device E2E. No device contact.
M2 Read-only SSH collection + snapshots + compare + evidence.
M3 Whole-router packs (BGP/MP-BGP/OSPF/IPsec/GRE profile first),
   vendor command grammars, lab drone verification + capture.
M4 ForgeCTM adapter + gate semantics + contract tests both sides.
M5 Scheduled deep checks, ForgeProbe external tests, upgrade soak.
Each milestone: cargo tests + E2E both GUI/no-ui modes, honest
labels, README step-by-step, zip. Real-device claims only after
lab packet capture with written capture log.

## 11. Open decisions for reviewers

D1 Separate tool vs inside ForgeCTM — is reuse worth glue cost?
D2 Scheduled deep checks in ForgeCheck vs ForgeProbe boundary.
D3 Evidence retention/redaction/encryption defaults.
D4 TextFSM engine: build own Rust subset vs crate; parity gate.
D5 Command grammar: allowlist grammar vs curated command catalogue
   with parameters only (no free-form command text).
D6 Adapter-down semantics: UNKNOWN-blocks-gate (proposed) vs
   warn-and-continue with explicit acknowledgement.
D7 Auto-rollback: never (proposed, offer only) vs opt-in policy.


## 11A. v2 normative amendments (P0 union, all adopted)

A1 Catalogue-first command safety (Qwen P0-1, ChatGPT P0-1):
- v1 has NO free-form command text and NO grammar-filter mode.
  Commands come only from a curated, versioned command catalogue
  (reviewed data change + tests to extend). Custom TextFSM
  templates operate only on catalogue-command output.
- Catalogue entry: command id, vendor/OS, typed parameters
  (IP/int/interface-name/enum/string-pattern), secret-output
  classification, pagination/session-setup exception if any,
  parser/template mapping, catalogue version.
- Typed intent variables validated per type; final expanded
  command validated against catalogue definition; newlines,
  semicolons, pipes, control characters rejected in values;
  vendor abbreviations/aliases normalized before validation;
  shell escapes and file-writing pipes prohibited.
- Audit: command id, catalogue version, parameters (redacted if
  sensitive), device, actor, pack hash.
- Sequencing fixed: catalogue model + validation + injection
  test suite in M1; no SSH session (including lab drones) before
  they pass. M2 = catalogue-backed read-only SSH collection.
  M3 = more vendor coverage + lab verification.

A2 Evidence security (P0-2):
- Redaction in memory at collection boundary BEFORE any
  persistence: SQLite, WAL, logs, retry history, error records,
  parsed tables, compare rows, exports. Unredacted raw never
  touches disk, even transiently.
- Catalogue flags secret-emitting commands: denied by default or
  specially redacted with tested corpus incl. reversible secrets.
- Encryption at rest with vault-custodied/vault-referenced key,
  never a key beside the SQLite file; vault-unavailable behaviour
  explicit (refuse collection rather than store unencrypted).
- Retention defaults: raw redacted 30 days, parsed/snapshots
  90 days, verdicts/summaries 1 year, audit per policy;
  configurable, purge audited.
- Evidence content-hashed (canonical redacted form), immutable
  run references; ForgeCTM links cannot point at mutated content.

A3 Verdict algebra (P0-3):
- Overall precedence: blocking FAIL > UNKNOWN >
  PASS_WITH_WARNINGS > PASS. NOT APPLICABLE excluded from pass
  counts, never inflates success.
- Applicable in pre but N/A in post = FAIL or UNKNOWN by
  evidence, never silent N/A/pass (service vanished).
- Every N/A: reason, selector, source, source timestamp,
  freshness; stale inventory cannot justify N/A.
- Warnings shown at approval and completion gate.

A4 Volatility classes (P0-4), in pack schema:
- identity/set exact; state expected; version allowed-change on
  upgrade; monotonic counters delta rules with reset/wrap
  detection via uptime (reboot zeroes counters legitimately);
  volatile tolerance/excluded.
- Traffic counters expected increase where traffic expected;
  error/discard/flap counters must not increase beyond tolerance.

A5 Contract + lifecycle frozen at M1 (P0-5):
- forgecheck/1 schema + lifecycle semantics frozen at M1
  (implementation may land in later milestones; M1 not bloated).
  Additive-only within /1; breaking = /2 with dual-support window.
- Approval pins: pack id/version/hash, intent snapshot+hash,
  pre_run_id + status + freshness TTL, device identity,
  push-plan correlation. Post compares to that exact baseline;
  stale pre = UNKNOWN.
- Run lifecycle QUEUED/RUNNING/CONVERGING/SOAK/COMPLETED,
  terminal FAILED/CANCELLED/EXPIRED; idempotent POST (retry must
  not re-hit devices), cancel, reattach by correlation after
  restart, run TTL, global run/concurrency budget, bounded waits.
- Intent validated against typed pack schema; default
  substitution visible in evidence.

A6 Machine identity + transport (P0-6):
- Scoped adapter service actor (create/read runs; no pack
  publish, no raw evidence), scheduled-run actor, token
  issuance/rotation/expiry/revocation.
- Authenticated transport (TLS) when not loopback-adjacent.
- Evidence links carry no credentials; operators authenticate.
- Host-key first-use = explicit audited operator action, never
  automatic TOFU on scheduled run; mismatch refuses.

A7 TextFSM parity gate (P0-7, D4):
- Crate-first (textfsm-rust is a lead, claims not accepted as
  evidence) behind independent release-blocking parity gate:
  real vendor fixtures x ntc-templates, field-by-field diff vs
  Python reference, explicit normalization of representation
  differences (e.g. [] vs [""]), engine+template versions pinned
  in pack hash and evidence, input-size + parse-time limits,
  ReDoS protection. Fail = constrained own subset, unsupported
  features rejected at publish, never discovered at runtime.

A8 Fail-closed preserved (P0-8): adapter down/timeout = UNKNOWN,
gate closed, no silent fallback; UNKNOWN != N/A everywhere;
no auto-rollback/ticket/scheduled apply; ForgeCTM built-in gates
remain intact, ForgeWitness is no bypass route. Escape path only:
explicit pack detachment + re-approval under SoD, labelled
built-in-gates-only.

A9 Decisions resolved: D1 separate tool; D2 scheduled = records
not alerts, ForgeProbe owns notification consuming verdicts,
minimum interval/rate budget, shared maintenance suppression;
D3 defaults in A2; D4 crate-first + parity gate; D5 catalogue
only, no free-form v1; D6 UNKNOWN blocks; D7 never auto-rollback
(offer + RunForge proposal under ForgeCTM approval; UNKNOWN never
triggers rollback). Name: ForgeWitness final-name first choice,
re-check before public repo.


## 11B. v2.1 errata (normative, closes Qwen P0-A/P0-B)

E1 Gate predicates over A3 algebra (P0-A):
- Per-check mapping: on_fail=block + FAIL -> overall FAIL;
  on_fail=warn + FAIL -> warning contributing PASS_WITH_WARNINGS
  if nothing worse; UNKNOWN at any on_fail -> overall UNKNOWN
  unless a blocking FAIL exists (precedence A3); N/A excluded.
- Submit predicate (pre): allow only PASS or
  PASS_WITH_WARNINGS with audited operator acknowledgement
  recorded in approval; FAIL/UNKNOWN refuse submit.
- Complete predicate (post): complete only on PASS or
  PASS_WITH_WARNINGS with audited operator acknowledgement;
  FAIL/UNKNOWN never complete, rollback offered only.
  PASS_WITH_WARNINGS is never silently counted as PASS.
- Pre applicable -> post N/A rule: fresh inventory/intent shows
  service removed without approved intent diff -> FAIL;
  stale/absent inventory -> UNKNOWN. Approved intent diff may
  declare expected N/A in advance (visible in approval).
- Engine/template version change invalidates in-flight approvals
  deliberately: re-pin pack hash + re-approval required.

E2 Wire contract id vs rename (P0-B):
- Wire contract id is name-independent: stays forgecheck/1 for
  the /1 lifetime regardless of display/final name (ForgeWitness
  first choice). Rename never touches wire id; /2 may rename.
- Section 0 to-verify name item reads ForgeWitness, re-check
  before public repo and before M1 freeze of any public surface.

E3 Overridden v1 lines struck: section 0 command-grammar
to-verify, section 7 grammar-allowlist bullet, pinned/TOFU
wording, redacted-where-patterns-match wording, section 4
counter-increasing operator, section 5 unconditional counters
increasing, section 11 "Open decisions" header — all superseded
by 11A/11B; A1/A2/A4/A6/A9 govern. Section 4 verdict enum adds
PASS_WITH_WARNINGS.


## 11C. v2.2 errata E4 (normative, closes Qwen P0-C)
- C1 Zero applicable checks (all N/A or none selected) at any
  stage = overall UNKNOWN, gate closed. Greenfield proceed only
  via explicit zero-applicable declaration visible + audited in
  approval. Vacuous PASS prohibited.
- C2 Any N/A whose justification source is stale or absent
  evaluates to UNKNOWN at every stage, not only pre->post.
- C3 Typing: per-check enum PASS/FAIL/UNKNOWN/NOT APPLICABLE
  only; PASS_WITH_WARNINGS is run-level only in forgecheck/1.
- Section 8 "Post-check PASS required" struck, E1 predicates
  govern. Warning acknowledgement actor bound to ForgeCTM
  approval/SoD roles, named in M1 contract freeze.

## 12. Muse position (reviewer 1, v1; v2 adopts P0 union)

Verdict: AGREE WITH CHANGES on v1 as direction, provided P0s:
P0-1 Adapter-down/timeout = UNKNOWN and gate closed (D6).
P0-2 Read-only command safety proven by grammar tests incl.
     pipe/escape/config attempts before any device contact.
P0-3 Evidence redaction + encryption before real raw storage.
P0-4 Pack hash + intent pinned into approval; post-approval
     pack change invalidates plan.
P0-5 UNKNOWN vs NOT APPLICABLE never merged, never green.
P0-6 No auto-rollback, no auto-ticket, no scheduled apply.
Reviewers: return AGREE / AGREE WITH CHANGES / DISAGREE, P0 list,
positions on D1-D7, and what would change your verdict.
