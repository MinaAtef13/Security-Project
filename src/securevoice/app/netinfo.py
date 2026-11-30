"""Local network helpers for the GUI: list lab interfaces, probe a TCP endpoint.

No packets are sent by interface discovery (a UDP socket "connect" only selects a
route). The probe is a single TCP connect to an address the user typed.
"""

from __future__ import annotations

import ipaddress
import socket


def classify(ip: str) -> str:
    a = ipaddress.ip_address(ip)
    if a.is_loopback:
        return "loopback"
    if a.is_link_local:
        return "link-local"
    if a.is_private:
        return "private LAN"
    return "public (not for the lab)"


def local_ipv4_addresses() -> list[tuple[str, str]]:
    found: list[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in found:
                found.append(ip)
    except OSError:
        pass
    try:  # the address of the default route (no traffic is sent by a UDP connect)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.254.254.254", 9))
            ip = s.getsockname()[0]
            if ip not in found and ip != "0.0.0.0":
                found.insert(0, ip)
    except OSError:
        pass
    out = [(ip, classify(ip)) for ip in found if not ipaddress.ip_address(ip).is_loopback]
    return out


def probe_tcp(host: str, port: int, timeout: float = 2.0) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"{host}:{port} accepted a TCP connection"
    except socket.timeout:
        return False, f"{host}:{port} did not answer within {timeout:g} s (wrong address, firewall, or client isolation)"
    except ConnectionRefusedError:
        return False, f"{host}:{port} refused the connection (nothing listening on that port yet?)"
    except OSError as exc:
        return False, f"{host}:{port} unreachable: {exc.strerror or exc}"
