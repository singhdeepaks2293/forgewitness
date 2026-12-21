#!/usr/bin/env python3
"""Attempt a packet capture of a real loopback TCP session (M2).

Standing rule: test protocols from the wire. This script:
1. checks for tcpdump/dumpcap,
2. tries an AF_PACKET raw socket (needs CAP_NET_RAW),
3. runs a real loopback TCP client/server exchange resembling an SSH
   banner + catalogue command, so there IS wire traffic to capture.
It reports exactly what happened. It never fabricates a pcap: if
capture is denied, it says so and exits 2 after the session proof.
"""
import shutil, socket, subprocess, sys, threading

def main():
    print(f"tcpdump: {shutil.which('tcpdump') or 'NOT FOUND'}")
    print(f"dumpcap: {shutil.which('dumpcap') or 'NOT FOUND'}")
    capture_ok = False
    tcpdump = shutil.which('tcpdump')
    if tcpdump:
        r = subprocess.run([tcpdump, '-i', 'lo', '-c', '1', '-w', '/tmp/fw-capture-attempt.pcap'],
                           capture_output=True, text=True, timeout=10)
        print(f"tcpdump -i lo attempt: exit={r.returncode} "
              f"stderr={r.stderr.strip()!r}")
        capture_ok = r.returncode == 0
    try:
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        s.close()
        capture_ok = True
        print("AF_PACKET raw socket: OK (capture possible)")
    except PermissionError as e:
        print(f"AF_PACKET raw socket: DENIED ({e})")
    except Exception as e:
        print(f"AF_PACKET raw socket: unavailable ({e})")

    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", 0))
    port = server.getsockname()[1]
    server.listen(1)
    received = []
    def serve():
        conn, _ = server.accept()
        conn.sendall(b"SSH-2.0-fake-ssh-shim\r\n")
        data = conn.recv(4096)
        received.append(data)
        conn.sendall(b"Arista EOS 4.32.1\r\n")
        conn.close()
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    client = socket.create_connection(("127.0.0.1", port), timeout=5)
    banner = client.recv(4096)
    client.sendall(b"show version\n")
    reply = client.recv(4096)
    client.close()
    t.join(timeout=5)
    server.close()
    print(f"loopback TCP session 127.0.0.1:{port}: banner={banner!r} "
          f"sent=b'show version\\n' server_received={received} reply={reply!r}")
    if banner.startswith(b"SSH-") and b"4.32" in reply:
        print("loopback session: OK (real TCP bytes on lo, not captured)")
    else:
        print("loopback session: FAILED")
        return 1
    if not capture_ok:
        print("capture result: NOT CAPTURED (tcpdump + AF_PACKET both permission-denied) "
              "- see CAPTURE-LOG.md; no pcap fabricated")
        return 2
    return 0

if __name__ == "__main__":
    sys.exit(main())
