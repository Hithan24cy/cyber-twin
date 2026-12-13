import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# Configure isolated test database before importing app
TEST_DB = Path(__file__).resolve().parent / "test_cyber_twin.db"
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
    token = res.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_health_and_auth_protection(client: TestClient):
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"

    # Protected routes must reject unauthenticated requests
    unauth = client.get("/api/dashboard/summary")
    assert unauth.status_code == 401

    # Bad login fails cleanly
    bad_login = client.post(
        "/api/auth/login",
        json={"email": "admin@cybertwin.dev", "password": "WrongPassword123", "operator_id": "CT-ADMIN-0001"},
    )
    assert bad_login.status_code == 401

    # Fake / invalid Operator ID on login must fail
    fake_id_login = client.post(
        "/api/auth/login",
        json={"email": "admin@cybertwin.dev", "password": "CyberTwin!Demo2026", "operator_id": "FAKE-9999"},
    )
    assert fake_id_login.status_code == 401

    # Disposable / fake email login & registration must be blocked
    fake_email_login = client.post(
        "/api/auth/login",
        json={"email": "fake@mailinator.com", "password": "StrongPass!2026"},
    )
    assert fake_email_login.status_code == 400

    fake_reg = client.post(
        "/api/auth/register",
        json={
            "email": "nobody@mailinator.com",
            "full_name": "Fake User",
            "operator_id": "CT-SOC-1001",
            "password": "StrongPass!2026",
        },
    )
    assert fake_reg.status_code == 400

    # Unrecognized Operator ID on registration must be blocked
    bad_id_reg = client.post(
        "/api/auth/register",
        json={
            "email": "security.analyst@gmail.com",
            "full_name": "Real Analyst",
            "operator_id": "FAKE-ID-0000",
            "password": "StrongPass!2026",
        },
    )
    assert bad_id_reg.status_code == 403

    # Valid Authorized Operator ID + real email triggers verification OTP before login
    valid_reg = client.post(
        "/api/auth/register",
        json={
            "email": "security.analyst@gmail.com",
            "full_name": "Real Analyst",
            "operator_id": "CT-SOC-1001",
            "password": "StrongPass!2026",
        },
    )
    assert valid_reg.status_code == 201, valid_reg.text
    otp = valid_reg.json()["dev_verification_code"]

    # Unverified user cannot log in yet
    unverified_login = client.post(
        "/api/auth/login",
        json={"email": "security.analyst@gmail.com", "password": "StrongPass!2026", "operator_id": "CT-SOC-1001"},
    )
    assert unverified_login.status_code == 403

    # Verify OTP activates account
    ver = client.post(
        "/api/auth/verify-email",
        json={"email": "security.analyst@gmail.com", "code": otp},
    )
    assert ver.status_code == 200
    assert "access_token" in ver.json()

    # Brute-force lockout after 5 consecutive failures on that new account
    for _ in range(5):
        client.post(
            "/api/auth/login",
            json={"email": "security.analyst@gmail.com", "password": "WrongPassword!99", "operator_id": "CT-SOC-1001"},
        )
    locked = client.post(
        "/api/auth/login",
        json={"email": "security.analyst@gmail.com", "password": "StrongPass!2026", "operator_id": "CT-SOC-1001"},
    )
    assert locked.status_code == 423


def test_network_devices_and_ip_safety(client: TestClient):
    headers = get_auth_headers(client)

    net_res = client.get("/api/network", headers=headers)
    assert net_res.status_code == 200
    net_data = net_res.json()
    assert len(net_data["devices"]) >= 5
    net_id = net_data["id"]

    # Reject public IP addresses strictly
    bad_ip = client.post(
        "/api/network/devices",
        headers=headers,
        json={
            "network_id": net_id,
            "name": "Forbidden Public Host",
            "device_type": "web_server",
            "ip_address": "8.8.8.8",
            "open_ports": [80],
        },
    )
    assert bad_ip.status_code == 422

    # Add valid RFC 5737 device
    add_res = client.post(
        "/api/network/devices",
        headers=headers,
        json={
            "network_id": net_id,
            "name": "Test Analytics Node",
            "device_type": "web_server",
            "ip_address": "192.0.2.99",
            "open_ports": [80, 443],
        },
    )
    assert add_res.status_code == 201, add_res.text
    dev_id = add_res.json()["id"]

    # Connect to first existing device
    first_dev_id = net_data["devices"][0]["id"]
    conn_res = client.post(
        "/api/network/connections",
        headers=headers,
        json={
            "network_id": net_id,
            "source_device_id": first_dev_id,
            "target_device_id": dev_id,
        },
    )
    assert conn_res.status_code == 201

    # Delete test device
    del_res = client.delete(f"/api/network/devices/{dev_id}", headers=headers)
    assert del_res.status_code == 200


def test_ai_engine_detection_and_risk_bands(client: TestClient):
    headers = get_auth_headers(client)

    # Normal traffic -> Low risk
    norm = client.post(
        "/api/ai/analyze",
        headers=headers,
        json={
            "packet_rate": 60,
            "failed_login_count": 0,
            "connection_frequency": 12,
            "unusual_port_count": 0,
            "data_transfer_mb": 6.0,
            "session_frequency": 8,
            "behavior_deviation": 5,
            "persist": False,
        },
    )
    assert norm.status_code == 200
    norm_a = norm.json()["analysis"]
    assert norm_a["risk_score"] < 30
    assert norm_a["severity"] == "Low"

    # DDoS spike -> High or Critical risk
    ddos = client.post(
        "/api/ai/analyze",
        headers=headers,
        json={
            "packet_rate": 4600,
            "failed_login_count": 2,
            "connection_frequency": 980,
            "unusual_port_count": 3,
            "data_transfer_mb": 320.0,
            "session_frequency": 520,
            "behavior_deviation": 90,
            "persist": True,
        },
    )
    assert ddos.status_code == 200
    ddos_a = ddos.json()["analysis"]
    assert ddos_a["is_anomalous"] is True
    assert ddos_a["predicted_category"] == "ddos_traffic"
    assert ddos_a["risk_score"] >= 60
    assert ddos_a["severity"] in {"High", "Critical"}


def test_simulation_lifecycle_and_defence_validation(client: TestClient):
    headers = get_auth_headers(client)
    net = client.get("/api/network", headers=headers).json()
    target_id = net["devices"][0]["id"]

    # Start & Stop simulation
    start_res = client.post(
        "/api/simulations/start",
        headers=headers,
        json={
            "network_id": net["id"],
            "target_device_id": target_id,
            "attack_type": "brute_force",
            "intensity": "high",
            "duration_seconds": 6,
        },
    )
    assert start_res.status_code == 201
    sim_id = start_res.json()["id"]

    pause_res = client.post(f"/api/simulations/{sim_id}/pause", headers=headers)
    assert pause_res.status_code == 200
    assert pause_res.json()["status"] == "paused"

    stop_res = client.post(f"/api/simulations/{sim_id}/stop", headers=headers)
    assert stop_res.status_code == 200
    assert stop_res.json()["status"] == "stopped"

    # Defence validation comparison
    def_res = client.post(
        "/api/defence/test",
        headers=headers,
        json={
            "network_id": net["id"],
            "target_device_id": target_id,
            "attack_type": "brute_force",
            "intensity": "high",
            "defence_type": "account_lockout",
        },
    )
    assert def_res.status_code == 201, def_res.text
    def_data = def_res.json()
    assert def_data["defended_risk_score"] < def_data["original_risk_score"]
    assert def_data["effectiveness_pct"] > 50.0


def test_dashboard_and_report_downloads(client: TestClient):
    headers = get_auth_headers(client)

    dash = client.get("/api/dashboard/summary", headers=headers)
    assert dash.status_code == 200
    assert dash.json()["kpis"]["total_devices"] >= 5

    # Generate PDF & CSV reports and download both
    for fmt in ("pdf", "csv"):
        gen = client.post(
            "/api/reports/generate",
            headers=headers,
            json={"title": f"Pytest {fmt.upper()} Audit", "report_format": fmt},
        )
        assert gen.status_code == 201, gen.text
        report_id = gen.json()["id"]

        dl = client.get(f"/api/reports/{report_id}/download", headers=headers)
        assert dl.status_code == 200
        assert len(dl.content) > 100

    # Threat intelligence filtering & status update
    threats = client.get("/api/ai/detection-history?severity=Critical", headers=headers)
    assert threats.status_code == 200
    if threats.json():
        tid = threats.json()[0]["id"]
        upd = client.patch(f"/api/ai/threats/{tid}", headers=headers, json={"status": "investigated"})
        assert upd.status_code == 200
        assert upd.json()["status"] == "investigated"

    # WebSocket telemetry connection smoke test
    with client.websocket_connect("/ws/telemetry") as ws:
        ws.send_text("ping")

