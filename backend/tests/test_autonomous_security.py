import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

TEST_DB = Path(__file__).resolve().parent / "test_autonomous_sec.db"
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

EICAR_BYTES = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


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


def test_full_autonomous_scan_remediate_rollback_and_hardening(client: TestClient):
    headers = get_auth_headers(client)

    # 1. Create intentionally vulnerable network
    preset = client.post(
        "/api/security/vulnerable-preset",
        headers=headers,
        json={"name": "Pytest Vulnerable Twin", "include_unsupported_check": False},
    )
    assert preset.status_code == 201, preset.text
    net_id = preset.json()["network_id"]
    initial_score = preset.json()["security_score"]
    assert initial_score < 60.0
    assert preset.json()["vulnerabilities_found"] >= 10

    # 2. Fetch detected vulnerabilities
    vulns = client.get(f"/api/security/vulnerabilities?network_id={net_id}", headers=headers).json()
    auto_ids = [v["id"] for v in vulns if v["auto_fix_supported"]]
    assert len(auto_ids) >= 10

    # 3. Unapproved remediation must NOT apply changes
    unapproved = client.post(
        "/api/security/remediate",
        headers=headers,
        json={
            "network_id": net_id,
            "vulnerability_ids": [auto_ids[0]],
            "approved_by_admin": False,
            "auto_verify": False,
        },
    )
    assert unapproved.status_code == 200
    assert unapproved.json()["actions"][0]["status"] == "pending_approval"

    # 4. Approved remediation + verification must raise score significantly
    remediated = client.post(
        "/api/security/remediate",
        headers=headers,
        json={
            "network_id": net_id,
            "vulnerability_ids": auto_ids,
            "approved_by_admin": True,
            "auto_verify": True,
        },
    )
    assert remediated.status_code == 200, remediated.text
    ver = remediated.json()["verification"]
    assert ver is not None
    assert ver["after_score"] > initial_score

    # 5. Rollback one remediation and confirm score drops back
    applied_id = next(a["id"] for a in remediated.json()["actions"] if a["status"] in {"applied", "verified"})
    rb = client.post(
        "/api/security/remediate/rollback",
        headers=headers,
        json={"remediation_id": applied_id},
    )
    assert rb.status_code == 200
    assert rb.json()["status"] == "rolled_back"
    assert rb.json()["after_score"] <= ver["after_score"]

    # 6. Apply Maximum Supported Hardening -> verify 100/100 when all checks pass
    harden = client.post(
        "/api/security/harden",
        headers=headers,
        json={"network_id": net_id, "profile": "maximum", "preview_only": False, "approved_by_admin": True},
    )
    assert harden.status_code == 200, harden.text
    assert harden.json()["verification"]["after_score"] == 100.0

    # 7. Undo hardening restores previous score
    undo = client.post(f"/api/security/harden/undo?network_id={net_id}", headers=headers)
    assert undo.status_code == 200
    assert undo.json()["after_score"] < 100.0


def test_unsupported_vulnerability_never_fakes_100(client: TestClient):
    headers = get_auth_headers(client)

    preset = client.post(
        "/api/security/vulnerable-preset",
        headers=headers,
        json={"name": "Unsupported Legacy Lab", "include_unsupported_check": True},
    )
    assert preset.status_code == 201
    net_id = preset.json()["network_id"]

    vulns = client.get(f"/api/security/vulnerabilities?network_id={net_id}", headers=headers).json()
    manual_vulns = [v for v in vulns if not v["auto_fix_supported"]]
    assert len(manual_vulns) == 1

    # Attempting auto-fix on unsupported module must fail cleanly
    fail_rem = client.post(
        "/api/security/remediate",
        headers=headers,
        json={"network_id": net_id, "vulnerability_ids": [manual_vulns[0]["id"]], "approved_by_admin": True},
    )
    assert fail_rem.status_code == 200
    assert fail_rem.json()["actions"][0]["status"] == "failed"

    # Even after maximum hardening, unsupported finding remains visible and score < 100
    harden = client.post(
        "/api/security/harden",
        headers=headers,
        json={"network_id": net_id, "profile": "maximum", "approved_by_admin": True},
    )
    assert harden.status_code == 200
    assert harden.json()["verification"]["after_score"] < 100.0
    score = client.get(f"/api/security/score?network_id={net_id}", headers=headers).json()
    assert score["unverified_checks"] >= 1
    assert score["all_checks_passed"] is False


def test_malware_scanner_eicar_quarantine_and_restore(client: TestClient):
    headers = get_auth_headers(client)

    # Benign upload
    clean_res = client.post(
        "/api/security/malware/scan",
        headers=headers,
        files={"file": ("clean_notes.txt", b"Standard diagnostic log output", "text/plain")},
    )
    assert clean_res.status_code == 200
    assert clean_res.json()["scan_status"] == "clean"

    # EICAR test signature upload
    eicar_res = client.post(
        "/api/security/malware/scan",
        headers=headers,
        files={"file": ("eicar.com.txt", EICAR_BYTES, "text/plain")},
    )
    assert eicar_res.status_code == 200
    eicar_data = eicar_res.json()
    assert eicar_data["scan_status"] == "malicious"
    assert eicar_data["risk_level"] == "Critical"
    scan_id = eicar_data["id"]

    # Quarantine & Restore
    q_res = client.post(f"/api/security/malware/{scan_id}/quarantine", headers=headers)
    assert q_res.status_code == 200
    assert q_res.json()["quarantined"] is True

    r_res = client.post(f"/api/security/malware/{scan_id}/restore", headers=headers)
    assert r_res.status_code == 200
    assert r_res.json()["quarantined"] is False


def test_ai_risk_monitor_response_and_security_report(client: TestClient):
    headers = get_auth_headers(client)

    # AI risk assessment
    ai_res = client.post(
        "/api/security/ai-risk",
        headers=headers,
        json={"packet_rate": 3800, "failed_login_count": 12, "connection_frequency": 750, "unusual_port_count": 8, "data_transfer_mb": 260, "session_frequency": 400, "behavior_deviation": 85},
    )
    assert ai_res.status_code == 200
    assert ai_res.json()["risk_score"] > 50

    # Live monitor probe
    probe = client.post(
        "/api/security/monitor/probe",
        headers=headers,
        json={"activity_type": "repeated_failed_logins", "intensity": "high"},
    )
    assert probe.status_code == 200
    event_id = probe.json()["event"]["id"]

    # Manual threat response + rollback
    resp = client.post(
        "/api/security/threat-response",
        headers=headers,
        json={"finding_id": event_id, "action_type": "account_lockout", "approved_by_admin": True, "mode": "manual"},
    )
    assert resp.status_code == 200
    resp_id = resp.json()["id"]

    rb = client.post(f"/api/security/threat-response/{resp_id}/rollback", headers=headers)
    assert rb.status_code == 200
    assert rb.json()["status"] == "rolled_back"

    # Security improvement PDF report
    rpt = client.post("/api/security/reports/generate?report_format=pdf", headers=headers)
    assert rpt.status_code == 201
    dl = client.get(f"/api/reports/{rpt.json()['id']}/download", headers=headers)
    assert dl.status_code == 200
    assert len(dl.content) > 200
