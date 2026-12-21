# ForgeWitness capture log

Standing rule: test protocols from the wire (decoded summary + saved
pcap), document symptom, capture evidence, root-cause reasoning, root
cause, fix, verification capture. No capture is ever fabricated: when
capture is impossible, this log says so with the evidence.

## M2 fake-SSH collection — capture attempt 2026-12-21

### Symptom
M2 adds read-only SSH collection. Before any real-device claim, the
collection traffic should be verified from a packet capture. In this
build environment, capture on loopback was attempted during a real
loopback TCP session (`scripts/capture_attempt.py`: SSH-like banner,
`show version` command, EOS version reply, all over real TCP on lo).

### Capture evidence (attempt output, 2026-12-21T16:28Z)
```text
tcpdump: /usr/bin/tcpdump
dumpcap: /usr/bin/dumpcap
tcpdump -i lo attempt: exit=1 stderr="tcpdump: lo: You don't have
  permission to perform this capture on that device
  (socket: Operation not permitted)"
AF_PACKET raw socket: DENIED ([Errno 1] Operation not permitted)
loopback TCP session 127.0.0.1:33563: banner=b'SSH-2.0-fake-ssh-shim\r\n'
  sent=b'show version\n' server_received=[b'show version\n']
  reply=b'Arista EOS 4.32.1\r\n'
loopback session: OK (real TCP bytes on lo, not captured)
capture result: NOT CAPTURED
```
No pcap file was produced. None is claimed.

### How the root cause was found
1. `tcpdump` 4.99.4 and `dumpcap` are installed, so this is not a
   missing-tool problem.
2. Both capture paths fail with EPERM at socket creation:
   tcpdump/libpcap ("socket: Operation not permitted") and a direct
   Python `AF_PACKET` raw socket (`[Errno 1] Operation not permitted`).
3. The process runs as uid 0, but `/proc/self/status` shows
   `CapEff: 000001ffffb7cfff`; bit 13 (CAP_NET_RAW) is **not** set.
   The container capability bounding set drops CAP_NET_RAW (and
   CAP_NET_ADMIN), so raw capture sockets are denied despite uid 0.

### Root cause
Build-environment capability restriction: CAP_NET_RAW dropped.
Not a ForgeWitness defect; the loopback TCP session itself worked.

### Fix
None applied in this environment (granting capabilities is an owner /
infrastructure decision, and M2 is fake-SSH labelled regardless).
M2 verification therefore rests on: the scripted fake `ssh` /
`ssh-keyscan` shims with an invocation log (proves e.g. host-key
mismatch refuses before ssh is invoked), cargo tests, and E2E in both
serve and --no-ui modes. A socket-level proxy "pcap" was deliberately
NOT synthesized — that would be a fabricated capture.

### Verification capture
**Owed.** Real capture must happen in M3 on the lab (owner server /
drone network, where tcpdump has permission), against a real SSH
session to a lab device, with the decoded summary + saved pcap
recorded here before any real-device support claim. Until then the
honest label stands: **M2 proven vs fake ssh shim only; no real
device contacted or verified.**
