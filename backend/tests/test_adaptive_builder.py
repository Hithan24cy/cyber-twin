import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

TEST_DB = Path(__file__).resolve().parent / "test_adaptive_builder.db"
if TEST_DB.exists():
    TEST_DB.unlink()

os.environ["DATABASE_URL"] = f"sqlite:///{TEST_DB.as_posix()}"
os.environ["APP_ENV"] = "development"
os.environ["SEED_DEMO_DATA"] = "true"

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database.session import engine  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c
    engine.dispose()
    if TEST_DB.exists():
        TEST_DB.unlink()


def get_auth_headers(client: TestClient) -> dict:
    res = client.post(
        "/api/auth/login",
        json={"email": "admin@cybertwin.dev", "password": "CyberTwin!Demo2026"},
    )
    assert res.status_code == 200, res.text
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_demo_network_scan_auto_protect_and_verify(client: TestClient):
    headers = get_auth_headers(client)

    # 1. Load required Demo Network (R1, FW1, PC-01..05, Server-01)
    demo = client.post("/api/builder/demo-network", headers=headers)
    assert demo.status_code == 201, demo.text
    demo_data = demo.json()
    net = demo_data["network"]
    ips = {d["name"]: d["ip_address"] for d in net["devices"]}

    assert ips["Router R1"] == "192.168.1.1"
    assert ips["Firewall FW1"] == "192.168.1.2"
    assert ips["PC-01"] == "192.168.1.10"
    assert ips["PC-02"] == "192.168.1.11"
    assert ips["PC-03"] == "192.168.1.12"
    assert ips["PC-04"] == "192.168.1.13"
    assert ips["PC-05"] == "192.168.1.14"
    assert ips["Server-01"] == "192.168.1.100"
    assert demo_data["vulnerabilities_found"] > 0

    # 2. Adaptive event when PC-01 goes offline
    pc01_id = next(d["id"] for d in net["devices"] if d["name"] == "PC-01")
    offline_res = client.put(
        f"/api/network/devices/{pc01_id}",
        headers=headers,
        json={"connection_status": "offline"},
    )
    assert offline_res.status_code == 200
    assert offline_res.json()["connection_status"] == "offline"

    events = client.get(f"/api/builder/adaptive-events?network_id={net['id']}", headers=headers).json()
    assert any(e["event_type"] == "offline_device_alert" for e in events)

    # 3. Auto Fix & Protect must require approval when approved_by_admin=False
    unapproved = client.post(
        "/api/builder/auto-protect",
        headers=headers,
        json={"network_id": net["id"], "approved_by_admin": False},
    )
    assert unapproved.status_code == 200
    assert unapproved.json()["approval_required"] is True

    # 4. Approved Auto Fix & Protect
    protected = client.post(
        "/api/builder/auto-protect",
        headers=headers,
        json={"network_id": net["id"], "approved_by_admin": True, "isolate_suspicious_devices": True, "activate_firewall": True},
    )
    assert protected.status_code == 200, protected.text
    assert protected.json()["applied"] is True
    assert protected.json()["verification"]["after_score"] > demo_data["security_score"]

    # 5. Verify Network Security + Attack Mitigation Recheck
    verify = client.post(
        "/api/builder/verify",
        headers=headers,
        json={"network_id": net["id"], "attack_type": "port_scan"},
    )
    assert verify.status_code == 200, verify.text
    v_data = verify.json()
    assert v_data["protective_controls"]["firewall_active_all"] is True
    assert v_data["attack_mitigation_recheck"]["effectiveness_pct"] > 50.0


def test_csv_import_and_local_discovery_ingest(client: TestClient):
    headers = get_auth_headers(client)

    csv_content = (
        "name,device_type,ip_address,mac_address,operating_system,open_ports\n"
        "Edge-R1,router,192.0.2.10,02:AA:00:00:00:01,Cisco IOS,22;80\n"
        "Web-01,server,192.0.2.20,02:AA:00:00:00:02,Ubuntu 22.04,80;443\n"
    ).encode("utf-8")

    imp = client.post(
        "/api/builder/import-file",
        headers=headers,
        files={"file": ("lab.csv", csv_content, "text/csv")},
    )
    assert imp.status_code == 201, imp.text
    assert all(d["origin_source"] == "imported" for d in imp.json()["devices"])

    # Discovery ingest clearly distinguishes origin_source='discovered'
    disc = client.post(
        "/api/builder/discover",
        headers=headers,
        json={
            "network_name": "Discovered Lab",
            "subnet_cidr": "192.168.10.0/24",
            "discovery_method": "authorized_inventory",
            "devices": [
                {"name": "LAN-GW", "device_type": "router", "ip_address": "192.168.10.1", "mac_address": "02:BB:00:00:00:01"},
                {"name": "LAN-PC", "device_type": "laptop", "ip_address": "192.168.10.15", "mac_address": "02:BB:00:00:00:15"},
            ],
        },
    )
    assert disc.status_code == 201, disc.text
    assert all(d["origin_source"] == "discovered" for d in disc.json()["devices"])

    # Real-time local host/LAN discovery + live OS telemetry stream start/stop
    rt_disc = client.post("/api/builder/realtime/discover-host", headers=headers)
    assert rt_disc.status_code == 201, rt_disc.text
    assert rt_disc.json()["live_telemetry"]["source"] == "live_os_nic_telemetry"
    assert len(rt_disc.json()["network"]["devices"]) >= 1

    rt_start = client.post("/api/builder/realtime/start", headers=headers)
    assert rt_start.status_code == 200
    assert rt_start.json()["enabled"] is True

    rt_stop = client.post("/api/builder/realtime/stop", headers=headers)
    assert rt_stop.status_code == 200
    assert rt_stop.json()["enabled"] is False
