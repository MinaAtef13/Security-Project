"""SecureVoice LAN check: reachability, round-trip time and throughput between two lab laptops,
BEFORE the Destination starts listening (a probe against a live Destination would be taken as its
session). Application-owned TCP on one port; no scanning, no other hosts.

On the laptop that will later LISTEN (Destination C, or relay B):
    .venv\\Scripts\\python.exe tools\\lan_check.py serve --bind 192.168.137.30 --port 50020
On the laptop that will later CONNECT to it (relay B -> C, Source A -> B):
    .venv\\Scripts\\python.exe tools\\lan_check.py probe --host 192.168.137.30 --port 50020
The probe reports TCP connect time, 50 echo round trips (min/median/p95/max) and a 5 s throughput
test compared with what SecureVoice needs (about 1.05 Mbit/s per direction, about 2.1 Mbit/s through
the relay laptop). Ctrl+C stops the server. Exit code 0 = path OK.
"""

from __future__ import annotations

import argparse
import ipaddress
import socket
import statistics
import struct
import sys
import time

MAGIC = b"SVLANCHK1"
NEED_MBIT = 1.045   # one direction of SecureVoice audio on the wire (2612 B x 50 frames/s)


def lab_ip(host: str) -> str:
    ip = ipaddress.ip_address(host)
    if ip.version != 4 or ip.is_unspecified:
        raise SystemExit("ERROR: give the explicit IPv4 address of the lab interface (not 0.0.0.0)")
    if not (ip.is_private or ip.is_loopback or ip.is_link_local):
        raise SystemExit(f"ERROR: {ip} is not a private/loopback/link-local lab address")
    return host


def recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed")
        buf += chunk
    return buf


def serve(args) -> int:
    lab_ip(args.bind)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    srv.bind((args.bind, args.port))
    srv.listen(1)
    srv.settimeout(1.0)
    print(f"LAN-CHECK SERVER on {args.bind}:{args.port} - waiting for a probe (Ctrl+C to stop)", flush=True)
    try:
        while True:
            try:
                c, peer = srv.accept()
            except socket.timeout:
                continue
            with c:
                c.settimeout(15)
                c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                try:
                    if recv_exact(c, len(MAGIC)) != MAGIC:
                        print(f"ignored non-lan-check client {peer[0]}", flush=True)
                        continue
                    c.sendall(MAGIC)
                    while True:
                        kind = recv_exact(c, 1)
                        if kind == b"P":                      # ping: echo 16 bytes
                            c.sendall(b"P" + recv_exact(c, 16))
                        elif kind == b"B":                    # bulk: length-prefixed block, count bytes
                            n = struct.unpack(">I", recv_exact(c, 4))[0]
                            recv_exact(c, n)
                        elif kind == b"E":                    # end of bulk: report bytes received
                            c.sendall(b"OK")
                        elif kind == b"Q":
                            break
                    print(f"probe from {peer[0]} completed", flush=True)
                except (ConnectionError, OSError) as exc:
                    print(f"probe from {peer[0]} ended: {exc}", flush=True)
            if args.once:
                return 0
    except KeyboardInterrupt:
        return 0
    finally:
        srv.close()


def probe(args) -> int:
    lab_ip(args.host)
    t0 = time.perf_counter()
    try:
        s = socket.create_connection((args.host, args.port), timeout=args.timeout)
    except OSError as exc:
        print(f"FAIL connect to {args.host}:{args.port}: {exc}")
        print("  - is 'lan_check.py serve' running on that laptop with this exact IP and port?")
        print("  - Windows firewall: run deploy\\firewall_open.ps1 there; network profile must be Private")
        print("  - hotspot/router 'client isolation' (AP isolation) blocks laptop-to-laptop traffic: use a "
              "Windows Mobile Hotspot on one laptop, another phone, or an Ethernet switch")
        print("  - both laptops on the same SSID/subnet? (ipconfig); VPN disabled?")
        return 1
    connect_ms = (time.perf_counter() - t0) * 1000
    with s:
        s.settimeout(10)
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(MAGIC)
        if recv_exact(s, len(MAGIC)) != MAGIC:
            print("FAIL: the server is not a SecureVoice lan_check server")
            return 1
        rtts = []
        for i in range(args.pings):
            payload = struct.pack(">QQ", i, time.perf_counter_ns())
            t = time.perf_counter()
            s.sendall(b"P" + payload)
            if recv_exact(s, 17)[1:] != payload:
                print("FAIL: corrupted echo")
                return 1
            rtts.append((time.perf_counter() - t) * 1000)
            time.sleep(0.02)
        block = bytes(8192)
        sent, t = 0, time.perf_counter()
        while time.perf_counter() - t < args.seconds:
            s.sendall(b"B" + struct.pack(">I", len(block)) + block)
            sent += len(block)
        s.sendall(b"E")
        recv_exact(s, 2)
        dt = time.perf_counter() - t
        s.sendall(b"Q")
    mbit = sent * 8 / dt / 1e6
    q = sorted(rtts)
    print(f"PASS connect {args.host}:{args.port} in {connect_ms:.1f} ms")
    print(f"RTT over {len(q)} echoes: min {q[0]:.2f} / median {statistics.median(q):.2f} / "
          f"p95 {q[int(0.95 * (len(q) - 1))]:.2f} / max {q[-1]:.2f} ms")
    verdict = "PASS" if mbit >= 4 * NEED_MBIT else ("WARN" if mbit >= 2 * NEED_MBIT else "FAIL")
    print(f"{verdict} throughput {mbit:.1f} Mbit/s for {args.seconds:g} s (SecureVoice needs ~{NEED_MBIT:.2f} Mbit/s "
          f"per direction, ~{2 * NEED_MBIT:.1f} Mbit/s through the relay; >= 4x headroom recommended)")
    return 0 if verdict != "FAIL" else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--bind", required=True)
    s.add_argument("--port", type=int, default=50020)
    s.add_argument("--once", action="store_true", help="exit after one probe")
    p = sub.add_parser("probe")
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, default=50020)
    p.add_argument("--pings", type=int, default=50)
    p.add_argument("--seconds", type=float, default=5.0)
    p.add_argument("--timeout", type=float, default=5.0)
    args = ap.parse_args(argv)
    return serve(args) if args.cmd == "serve" else probe(args)


if __name__ == "__main__":
    sys.exit(main())
