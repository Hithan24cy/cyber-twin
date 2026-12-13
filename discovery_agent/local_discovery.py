"""
CYBER TWIN — Optional Local Network Discovery Agent
Run ONLY on networks you own or have explicit authorization to inspect.

Supported discovery methods:
  1. Local ARP table parsing (arp -a)
  2. Authorized JSON/CSV device inventory import
  3. Optional SNMP sysDescr probe (UDP/161) or Router HTTP API inventory endpoint

Usage (PowerShell):
  .\\backend\\.venv\\Scripts\\python.exe discovery_agent\\local_discovery.py --token <JWT_TOKEN>
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import platform
import re
import socket
import subprocess
from pathlib import Path
from typing import Any, Dict, List

import httpx

ALLOWED_PRIVATE_RANGES = (
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def is_authorized_private_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.version == 4 and any(addr in net for net in ALLOWED_PRIVATE_RANGES)
    except ValueError:
        return False


def discover_via_arp() -> List[Dict[str, Any]]:
    devices: List[Dict[str, Any]] = []
    proc = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=6, check=False)
    for line in proc.stdout.splitlines():
        match = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{17})", line)
        if not match:
            continue
        ip_str, mac_str = match.group(1), match.group(2).replace("-", ":").upper()
        if not is_authorized_private_ip(ip_str):
            continue
        if any(d["ip_address"] == ip_str for d in devices):
            continue
        devices.append({
            "name": f"LAN-Host-{ip_str.split('.')[-1]}",
            "device_type": "router" if ip_str.endswith(".1") else "desktop_pc",
            "ip_address": ip_str,
            "mac_address": mac_str,
            "operating_system": f"ARP Discovered ({platform.system()} LAN)",
            "open_ports": [80, 443],
        })
    return devices


def probe_snmp_reachability(ip_str: str, timeout: float = 0.3) -> bool:
    """Checks UDP/161 SNMP reachability only on authorized private IPs."""
    if not is_authorized_private_ip(ip_str):
        return False
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        # Minimal SNMPv1 GetRequest OID 1.3.6.1.2.1.1.1.0 (community 'public')
        packet = bytes.fromhex("302902010004067075626c6963a01c020400000001020100020100300e300c06082b060102010101000500")
        sock.sendto(packet, (ip_str, 161))
        data, _ = sock.recvfrom(1024)
        sock.close()
        return len(data) > 0
    except Exception:
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="CYBER TWIN Authorized Local Discovery Agent")
    parser.add_argument("--api-url", default="http://127.0.0.1:8000", help="CYBER TWIN backend URL")
    parser.add_argument("--token", required=False, help="Admin JWT token from /api/auth/login")
    parser.add_argument("--inventory", required=False, help="Optional authorized JSON inventory file")
    parser.add_argument("--check-snmp", action="store_true", help="Probe SNMP UDP/161 on discovered private hosts")
    args = parser.parse_args()

    if args.inventory:
        inv_path = Path(args.inventory)
        data = json.loads(inv_path.read_text(encoding="utf-8"))
        devices = data.get("devices", [])
        method = "authorized_inventory"
    else:
        devices = discover_via_arp()
        method = "local_arp_snmp" if args.check_snmp else "local_arp_agent"
        if args.check_snmp:
            for d in devices:
                if probe_snmp_reachability(d["ip_address"]):
                    d["open_ports"] = sorted(set(d.get("open_ports", []) + [161]))

    print(json.dumps({"discovery_method": method, "devices": devices}, indent=2))

    if args.token and devices:
        res = httpx.post(
            f"{args.api_url}/api/builder/discover",
            headers={"Authorization": f"Bearer {args.token}"},
            json={
                "network_name": "Authorized Local Discovery Twin",
                "subnet_cidr": "192.168.1.0/24",
                "discovery_method": method,
                "devices": devices,
            },
            timeout=15.0,
        )
        print("Ingest response:", res.status_code, res.text)


if __name__ == "__main__":
    main()
