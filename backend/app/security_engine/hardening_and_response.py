from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.models.entities import NetworkConnection, VirtualDevice
from app.models.security_entities import (
    DevicePosture,
    SecurityAuditLog,
    SecurityFinding,
    SecurityPolicy,
    ThreatResponse,
)
from app.security_engine.posture import ensure_network_security_state
from app.security_engine.remediation_and_verify import _snapshot_posture, verify_network_security
from app.security_engine.risk_and_score import calculate_security_score, compute_ai_risk_assessment

HARDENING_PROFILES: Dict[str, Dict[str, Any]] = {
    "basic": {
        "name": "Basic Protection",
        "description": "Enables host firewalls, security logging, and removes insecure cleartext telnet/ftp services.",
        "controls": [
            "Enable virtual host firewalls with default-deny inbound",
            "Disable legacy plaintext telnet & ftp services",
            "Enable host security audit logging",
        ],
    },
    "standard": {
        "name": "Standard Protection",
        "description": "Adds strong password policies, account lockout, TLS 1.3 enforcement, and least-privilege permissions.",
        "controls": [
            "All Basic Protection controls",
            "Enforce 14-char complex passwords & account lockout",
            "Enforce TLSv1.3 transport encryption",
            "Switch service permissions to Least-Privilege mode",
        ],
    },
    "advanced": {
        "name": "Advanced Protection",
        "description": "Adds network segmentation, management access restrictions, rate limiting, and software patching.",
        "controls": [
            "All Standard Protection controls",
            "Patch OpenSSH, Nginx, OpenSSL, and PostgreSQL versions",
            "Enable subnet segmentation & management access restrictions",
            "Enable traffic rate limiting across endpoints",
        ],
    },
    "maximum": {
        "name": "Maximum Supported Protection",
        "description": "Applies full CIS/NIST virtual hardening including MFA, file integrity monitoring, and strict zero-trust rules.",
        "controls": [
            "All Advanced Protection controls",
            "Enforce Multi-Factor Authentication (MFA) on all devices",
            "Enable File Integrity Monitoring (FIM) across hosts",
            "Apply strict firewall & segmentation policy verification",
        ],
    },
}


def apply_hardening_profile(
    db: Session,
    network_id: int,
    profile: str,
    user_id: Optional[int],
    preview_only: bool = False,
    approved_by_admin: bool = True,
) -> Dict[str, Any]:
    if profile not in HARDENING_PROFILES:
        raise ValueError(f"Unknown hardening profile: {profile}")

    policy: SecurityPolicy = ensure_network_security_state(db, network_id)
    devices = db.query(VirtualDevice).filter(VirtualDevice.network_id == network_id).all()
    postures = {
        p.device_id: p
        for p in db.query(DevicePosture).filter(DevicePosture.network_id == network_id).all()
    }

    profile_meta = HARDENING_PROFILES[profile]
    if preview_only or not approved_by_admin:
        return {
            "preview": True,
            "profile": profile,
            "profile_name": profile_meta["name"],
            "description": profile_meta["description"],
            "proposed_changes": profile_meta["controls"],
            "affected_devices": [{"id": d.id, "name": d.name, "ip": d.ip_address} for d in devices],
            "applied": False,
        }

    # Save full rollback snapshot
    snapshot: Dict[str, Any] = {
        "previous_profile": policy.active_profile,
        "devices": {},
    }
    for dev in devices:
        p = postures.get(dev.id)
        if p:
            snapshot["devices"][str(dev.id)] = _snapshot_posture(dev, p)

    policy.previous_snapshot = snapshot
    policy.active_profile = profile

    # Apply deterministic controls per profile tier
    for dev in devices:
        p = postures.get(dev.id)
        if not p:
            continue

        # Tier 1: Basic
        p.firewall_enabled = True
        p.firewall_rules = ["deny_default_inbound", "allow_https_443"]
        p.running_services = [s for s in (p.running_services or []) if s not in {"telnet", "ftp"}]
        dev.open_ports = [port for port in (dev.open_ports or []) if port not in {21, 23}]
        p.logging_enabled = True

        # Tier 2: Standard
        if profile in {"standard", "advanced", "maximum"}:
            pwd = dict(p.password_policy or {})
            pwd["min_length"] = 14
            pwd["require_complexity"] = True
            pwd["max_attempts"] = 5
            if profile == "maximum":
                pwd["mfa_enabled"] = True
            p.password_policy = pwd
            p.account_lockout_enabled = True
            p.tls_version = "TLSv1.3"
            p.permissions_mode = "least_privilege"

        # Tier 3: Advanced
        if profile in {"advanced", "maximum"}:
            pkgs = dict(p.software_packages or {})
            if "openssh" in pkgs:
                pkgs["openssh"] = "9.6p1"
            if "nginx" in pkgs:
                pkgs["nginx"] = "1.26.2"
            if "openssl" in pkgs:
                pkgs["openssl"] = "3.0.14"
            if "postgresql" in pkgs:
                pkgs["postgresql"] = "16.4"
            p.software_packages = pkgs
            p.access_restricted = True
            p.segmentation_enabled = True
            p.rate_limiting_enabled = True

        # Tier 4: Maximum
        if profile == "maximum":
            p.file_integrity_monitoring = True
            if dev.status == "suspicious":
                dev.status = "normal"
            dev.risk_score = min(dev.risk_score, 12.0)

    db.add(
        SecurityAuditLog(
            network_id=network_id,
            user_id=user_id,
            action="hardening_profile_applied",
            target_resource=profile_meta["name"],
            status="success",
            details=f"Applied {profile_meta['name']} across {len(devices)} virtual devices.",
        )
    )
    db.commit()

    verification = verify_network_security(db, network_id=network_id, user_id=user_id)
    return {
        "preview": False,
        "applied": True,
        "profile": profile,
        "profile_name": profile_meta["name"],
        "proposed_changes": profile_meta["controls"],
        "verification": verification,
    }


def undo_hardening(db: Session, network_id: int, user_id: Optional[int]) -> Dict[str, Any]:
    policy = ensure_network_security_state(db, network_id)
    snap = policy.previous_snapshot or {}
    dev_snaps = snap.get("devices") or {}
    if not dev_snaps:
        raise ValueError("No hardening rollback snapshot available.")

    devices = {
        str(d.id): d
        for d in db.query(VirtualDevice).filter(VirtualDevice.network_id == network_id).all()
    }
    postures = {
        str(p.device_id): p
        for p in db.query(DevicePosture).filter(DevicePosture.network_id == network_id).all()
    }

    for dev_id_str, s in dev_snaps.items():
        dev = devices.get(dev_id_str)
        p = postures.get(dev_id_str)
        if not dev or not p:
            continue
        dev.open_ports = list(s.get("open_ports", dev.open_ports))
        dev.risk_score = float(s.get("risk_score", dev.risk_score))
        p.software_packages = dict(s.get("software_packages", p.software_packages))
        p.running_services = list(s.get("running_services", p.running_services))
        p.firewall_enabled = bool(s.get("firewall_enabled", p.firewall_enabled))
        p.firewall_rules = list(s.get("firewall_rules", p.firewall_rules))
        p.password_policy = dict(s.get("password_policy", p.password_policy))
        p.permissions_mode = s.get("permissions_mode", p.permissions_mode)
        p.tls_version = s.get("tls_version", p.tls_version)
        p.access_restricted = bool(s.get("access_restricted", p.access_restricted))
        p.logging_enabled = bool(s.get("logging_enabled", p.logging_enabled))
        p.segmentation_enabled = bool(s.get("segmentation_enabled", p.segmentation_enabled))
        p.file_integrity_monitoring = bool(s.get("file_integrity_monitoring", p.file_integrity_monitoring))
        p.rate_limiting_enabled = bool(s.get("rate_limiting_enabled", p.rate_limiting_enabled))
        p.account_lockout_enabled = bool(s.get("account_lockout_enabled", p.account_lockout_enabled))

    policy.active_profile = snap.get("previous_profile", "none")
    policy.previous_snapshot = {}
    db.add(
        SecurityAuditLog(
            network_id=network_id,
            user_id=user_id,
            action="hardening_rolled_back",
            target_resource=f"network_{network_id}",
            status="success",
            details="Restored pre-hardening configuration snapshot.",
        )
    )
    db.commit()
    verification = verify_network_security(db, network_id=network_id, user_id=user_id)
    return {"rolled_back": True, "active_profile": policy.active_profile, "verification": verification}


MONITOR_TEMPLATES: Dict[str, Dict[str, Any]] = {
    "repeated_failed_logins": {
        "features": {"packet_rate": 265, "failed_login_count": 52, "connection_frequency": 82, "unusual_port_count": 1, "data_transfer_mb": 10.5, "session_frequency": 95, "behavior_deviation": 67},
        "response": "Enable Account Lockout & Rate Limiting on authentication endpoints.",
        "auto_action": "account_lockout",
    },
    "abnormal_traffic_spike": {
        "features": {"packet_rate": 4100, "failed_login_count": 2, "connection_frequency": 920, "unusual_port_count": 3, "data_transfer_mb": 305, "session_frequency": 470, "behavior_deviation": 86},
        "response": "Enable Rate Limiting and Firewall Filtering at the virtual gateway.",
        "auto_action": "rate_limiting",
    },
    "suspicious_connection_frequency": {
        "features": {"packet_rate": 520, "failed_login_count": 1, "connection_frequency": 175, "unusual_port_count": 36, "data_transfer_mb": 7.0, "session_frequency": 48, "behavior_deviation": 71},
        "response": "Apply Firewall Port Filtering and block lateral probes.",
        "auto_action": "firewall_filtering",
    },
    "unusual_data_transfer": {
        "features": {"packet_rate": 790, "failed_login_count": 1, "connection_frequency": 54, "unusual_port_count": 6, "data_transfer_mb": 640, "session_frequency": 30, "behavior_deviation": 78},
        "response": "Isolate suspicious device or block outbound connections.",
        "auto_action": "block_connection",
    },
    "unexpected_service_activity": {
        "features": {"packet_rate": 430, "failed_login_count": 3, "connection_frequency": 115, "unusual_port_count": 19, "data_transfer_mb": 22.0, "session_frequency": 44, "behavior_deviation": 64},
        "response": "Restrict suspicious sessions and disable unauthorized ports.",
        "auto_action": "restrict_session",
    },
    "unauthorized_access_attempt": {
        "features": {"packet_rate": 310, "failed_login_count": 28, "connection_frequency": 96, "unusual_port_count": 4, "data_transfer_mb": 14.0, "session_frequency": 68, "behavior_deviation": 72},
        "response": "Lock target account and enforce access restrictions.",
        "auto_action": "account_lockout",
    },
}


def trigger_live_monitor_finding(
    db: Session,
    network_id: int,
    device_id: Optional[int],
    activity_type: str,
    intensity: str,
    user_id: Optional[int],
) -> Dict[str, Any]:
    policy = ensure_network_security_state(db, network_id)
    template = MONITOR_TEMPLATES.get(activity_type, MONITOR_TEMPLATES["repeated_failed_logins"])
    mult = {"medium": 0.9, "high": 1.15, "critical": 1.4}.get(intensity, 1.0)
    features = {k: round(v * mult, 2) for k, v in template["features"].items()}

    assessment = compute_ai_risk_assessment(db, network_id, device_id, features)
    target_id = assessment["device_id"]

    finding = SecurityFinding(
        event_uid=f"EVT-{uuid.uuid4().hex[:8].upper()}",
        network_id=network_id,
        device_id=target_id,
        source_type="live_monitor",
        activity_type=activity_type,
        severity=assessment["severity"],
        risk_score=assessment["risk_score"],
        model_confidence=assessment["model_confidence"],
        assessment_score=assessment["security_assessment_score"],
        explanation=assessment["explanation"],
        recommended_response=template["response"],
        evidence_data=features,
        status="open",
    )
    db.add(finding)
    if target_id and assessment["risk_score"] >= 50.0:
        dev = db.query(VirtualDevice).filter(VirtualDevice.id == target_id).first()
        if dev and dev.status != "isolated":
            dev.status = "suspicious"
            dev.risk_score = assessment["risk_score"]

    db.commit()
    db.refresh(finding)

    auto_response = None
    if policy.auto_response_mode == "approved_auto":
        auto_response = execute_threat_response(
            db=db,
            network_id=network_id,
            finding_id=finding.id,
            device_id=target_id,
            action_type=template["auto_action"],
            user_id=user_id,
            approved_by_admin=True,
            mode="approved_auto",
        )

    calculate_security_score(db, network_id=network_id, persist=True)
    return {"finding": finding, "auto_response": auto_response}


def execute_threat_response(
    db: Session,
    network_id: int,
    finding_id: Optional[int],
    device_id: Optional[int],
    action_type: str,
    user_id: Optional[int],
    approved_by_admin: bool = True,
    mode: str = "manual",
) -> ThreatResponse:
    finding = db.query(SecurityFinding).filter(SecurityFinding.id == finding_id).first() if finding_id else None
    target_dev_id = device_id or (finding.device_id if finding else None)
    device = db.query(VirtualDevice).filter(VirtualDevice.id == target_dev_id).first() if target_dev_id else None
    posture = db.query(DevicePosture).filter(DevicePosture.device_id == device.id).first() if device else None

    backup: Dict[str, Any] = {}
    if device and posture:
        backup = _snapshot_posture(device, posture)
        backup["device_status"] = device.status

    if not approved_by_admin:
        resp = ThreatResponse(
            response_uid=f"RSP-{uuid.uuid4().hex[:8].upper()}",
            network_id=network_id,
            finding_id=finding.id if finding else None,
            device_id=device.id if device else None,
            action_type=action_type,
            mode=mode,
            status="pending_approval",
            backup_snapshot=backup,
            notes=f"Action '{action_type}' queued for administrator approval.",
            executed_by_id=user_id,
        )
        db.add(resp)
        db.commit()
        db.refresh(resp)
        return resp

    notes = f"Executed '{action_type}' safely within isolated twin."
    if device and posture:
        if action_type == "isolate_device":
            device.status = "isolated"
            device.risk_score = min(device.risk_score, 20.0)
            db.query(NetworkConnection).filter(
                (NetworkConnection.source_device_id == device.id)
                | (NetworkConnection.target_device_id == device.id)
            ).update({NetworkConnection.status: "blocked"}, synchronize_session=False)
            notes = f"Isolated virtual device {device.name} ({device.ip_address}) and blocked active links."
        elif action_type == "block_connection":
            db.query(NetworkConnection).filter(
                (NetworkConnection.source_device_id == device.id)
                | (NetworkConnection.target_device_id == device.id)
            ).update({NetworkConnection.status: "blocked"}, synchronize_session=False)
            device.risk_score = max(12.0, round(device.risk_score * 0.45, 1))
            if device.status == "suspicious":
                device.status = "normal"
            notes = f"Blocked suspicious virtual connections for {device.name}."
        elif action_type == "firewall_filtering":
            posture.firewall_enabled = True
            posture.firewall_rules = ["deny_default_inbound", "allow_https_443"]
            device.risk_score = max(12.0, round(device.risk_score * 0.5, 1))
            if device.status == "suspicious":
                device.status = "normal"
            notes = f"Applied strict firewall filtering on {device.name}."
        elif action_type == "rate_limiting":
            posture.rate_limiting_enabled = True
            device.packet_rate = min(device.packet_rate, 65.0)
            device.risk_score = max(12.0, round(device.risk_score * 0.5, 1))
            if device.status == "suspicious":
                device.status = "normal"
            notes = f"Enabled rate limiting on {device.name}."
        elif action_type == "account_lockout":
            posture.account_lockout_enabled = True
            pwd = dict(posture.password_policy or {})
            pwd["max_attempts"] = 5
            posture.password_policy = pwd
            device.risk_score = max(12.0, round(device.risk_score * 0.55, 1))
            if device.status == "suspicious":
                device.status = "normal"
            notes = f"Enforced account lockout policy on {device.name}."
        elif action_type == "restrict_session":
            posture.access_restricted = True
            device.risk_score = max(12.0, round(device.risk_score * 0.6, 1))
            if device.status == "suspicious":
                device.status = "normal"
            notes = f"Restricted suspicious sessions on {device.name}."

    if finding:
        finding.status = "mitigated"

    resp = ThreatResponse(
        response_uid=f"RSP-{uuid.uuid4().hex[:8].upper()}",
        network_id=network_id,
        finding_id=finding.id if finding else None,
        device_id=device.id if device else None,
        action_type=action_type,
        mode=mode,
        status="executed",
        backup_snapshot=backup,
        notes=notes,
        executed_by_id=user_id,
        executed_at=datetime.now(timezone.utc),
    )
    db.add(resp)
    db.add(
        SecurityAuditLog(
            network_id=network_id,
            user_id=user_id,
            action=f"threat_response_{action_type}",
            target_resource=device.name if device else f"network_{network_id}",
            status="success",
            details=notes,
        )
    )
    db.commit()
    db.refresh(resp)
    calculate_security_score(db, network_id=network_id, persist=True)
    return resp


def rollback_threat_response(db: Session, response_id: int, user_id: Optional[int]) -> ThreatResponse:
    resp = db.query(ThreatResponse).filter(ThreatResponse.id == response_id).first()
    if not resp:
        raise ValueError("Threat response record not found.")

    snap = resp.backup_snapshot or {}
    if resp.device_id:
        dev = db.query(VirtualDevice).filter(VirtualDevice.id == resp.device_id).first()
        posture = db.query(DevicePosture).filter(DevicePosture.device_id == resp.device_id).first()
        if dev and posture and snap:
            dev.status = snap.get("device_status", "normal")
            dev.risk_score = float(snap.get("risk_score", dev.risk_score))
            posture.firewall_enabled = bool(snap.get("firewall_enabled", posture.firewall_enabled))
            posture.firewall_rules = list(snap.get("firewall_rules", posture.firewall_rules))
            posture.rate_limiting_enabled = bool(snap.get("rate_limiting_enabled", posture.rate_limiting_enabled))
            posture.account_lockout_enabled = bool(snap.get("account_lockout_enabled", posture.account_lockout_enabled))
            posture.access_restricted = bool(snap.get("access_restricted", posture.access_restricted))
            db.query(NetworkConnection).filter(
                (NetworkConnection.source_device_id == dev.id)
                | (NetworkConnection.target_device_id == dev.id)
            ).update({NetworkConnection.status: "active"}, synchronize_session=False)

    resp.status = "rolled_back"
    db.add(
        SecurityAuditLog(
            network_id=resp.network_id,
            user_id=user_id,
            action="threat_response_rolled_back",
            target_resource=resp.response_uid,
            status="success",
            details=f"Rolled back response '{resp.action_type}'.",
        )
    )
    db.commit()
    db.refresh(resp)
    calculate_security_score(db, network_id=resp.network_id, persist=True)
    return resp
