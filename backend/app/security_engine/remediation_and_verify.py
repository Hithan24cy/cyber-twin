from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.models.entities import VirtualDevice
from app.models.security_entities import (
    DevicePosture,
    RemediationAction,
    SecurityAuditLog,
    SecurityScore,
    VerificationResult,
    Vulnerability,
)
from app.security_engine.risk_and_score import calculate_security_score
from app.security_engine.vulnerability_scanner import run_vulnerability_scan


def _snapshot_posture(device: VirtualDevice, posture: DevicePosture) -> Dict[str, Any]:
    return {
        "open_ports": list(device.open_ports or []),
        "risk_score": float(device.risk_score),
        "software_packages": dict(posture.software_packages or {}),
        "running_services": list(posture.running_services or []),
        "firewall_enabled": bool(posture.firewall_enabled),
        "firewall_rules": list(posture.firewall_rules or []),
        "password_policy": dict(posture.password_policy or {}),
        "permissions_mode": posture.permissions_mode,
        "tls_version": posture.tls_version,
        "access_restricted": bool(posture.access_restricted),
        "logging_enabled": bool(posture.logging_enabled),
        "segmentation_enabled": bool(posture.segmentation_enabled),
        "file_integrity_monitoring": bool(posture.file_integrity_monitoring),
        "rate_limiting_enabled": bool(posture.rate_limiting_enabled),
        "account_lockout_enabled": bool(posture.account_lockout_enabled),
    }


def describe_expected_changes(action_key: str) -> List[str]:
    mapping = {
        "patch_openssh": ["Upgrade virtual OpenSSH package to 9.6p1"],
        "patch_nginx": ["Upgrade virtual Nginx package to 1.26.2"],
        "patch_openssl": ["Upgrade virtual OpenSSL library to 3.0.14"],
        "patch_postgresql": ["Upgrade virtual PostgreSQL engine to 16.4"],
        "harden_firewall": ["Enable host firewall", "Replace 'allow_any_inbound' with 'deny_default_inbound' + 'allow_https_443'"],
        "disable_insecure_services": ["Stop plaintext telnet & ftp services", "Close virtual ports 21 and 23"],
        "harden_password_policy": ["Enforce password min_length=14 & complexity", "Enable MFA and account lockout (5 attempts)"],
        "enforce_tls13": ["Enforce TLSv1.3 transport security and disable legacy TLSv1.0/1.1"],
        "restrict_permissions": ["Switch permissions_mode from permissive_wildcard to least_privilege"],
        "enable_access_restrictions": ["Enable subnet segmentation and management access restrictions"],
        "enable_logging": ["Enable host security telemetry & audit logging"],
    }
    return mapping.get(action_key, ["Manual vendor or administrator intervention required; no automated patch available."])


def _apply_fix_to_posture(device: VirtualDevice, posture: DevicePosture, action_key: str) -> bool:
    pkgs = dict(posture.software_packages or {})
    services = list(posture.running_services or [])
    ports = list(device.open_ports or [])
    rules = list(posture.firewall_rules or [])
    pwd = dict(posture.password_policy or {})

    if action_key == "patch_openssh":
        pkgs["openssh"] = "9.6p1"
        posture.software_packages = pkgs
        return True
    if action_key == "patch_nginx":
        pkgs["nginx"] = "1.26.2"
        posture.software_packages = pkgs
        return True
    if action_key == "patch_openssl":
        pkgs["openssl"] = "3.0.14"
        posture.software_packages = pkgs
        return True
    if action_key == "patch_postgresql":
        pkgs["postgresql"] = "16.4"
        posture.software_packages = pkgs
        return True
    if action_key == "harden_firewall":
        posture.firewall_enabled = True
        new_rules = [r for r in rules if r != "allow_any_inbound"]
        if "deny_default_inbound" not in new_rules:
            new_rules.append("deny_default_inbound")
        if "allow_https_443" not in new_rules:
            new_rules.append("allow_https_443")
        posture.firewall_rules = new_rules
        return True
    if action_key == "disable_insecure_services":
        posture.running_services = [s for s in services if s not in {"telnet", "ftp"}]
        device.open_ports = [p for p in ports if p not in {21, 23}]
        return True
    if action_key == "harden_password_policy":
        pwd["min_length"] = 14
        pwd["require_complexity"] = True
        pwd["max_attempts"] = 5
        pwd["mfa_enabled"] = True
        posture.password_policy = pwd
        posture.account_lockout_enabled = True
        return True
    if action_key == "enforce_tls13":
        posture.tls_version = "TLSv1.3"
        return True
    if action_key == "restrict_permissions":
        posture.permissions_mode = "least_privilege"
        return True
    if action_key == "enable_access_restrictions":
        posture.access_restricted = True
        posture.segmentation_enabled = True
        return True
    if action_key == "enable_logging":
        posture.logging_enabled = True
        return True
    return False


def apply_remediations(
    db: Session,
    network_id: int,
    vulnerability_ids: List[int],
    user_id: Optional[int],
    approved_by_admin: bool = True,
    auto_verify: bool = True,
) -> Dict[str, Any]:
    prev_score_rec = (
        db.query(SecurityScore)
        .filter(SecurityScore.network_id == network_id)
        .order_by(SecurityScore.calculated_at.desc())
        .first()
    )
    before_score = prev_score_rec.overall_score if prev_score_rec else calculate_security_score(db, network_id).overall_score

    vulns = (
        db.query(Vulnerability)
        .filter(Vulnerability.network_id == network_id, Vulnerability.id.in_(vulnerability_ids))
        .all()
    )
    if not vulns:
        raise ValueError("No matching vulnerabilities found for remediation.")

    actions_created: List[RemediationAction] = []
    now = datetime.now(timezone.utc)

    for vuln in vulns:
        device = db.query(VirtualDevice).filter(VirtualDevice.id == vuln.device_id).first()
        posture = db.query(DevicePosture).filter(DevicePosture.device_id == vuln.device_id).first()
        if not device or not posture:
            continue

        expected = describe_expected_changes(vuln.remediation_action_key)
        snapshot = _snapshot_posture(device, posture)

        if not vuln.auto_fix_supported:
            action = RemediationAction(
                action_uid=f"REM-{uuid.uuid4().hex[:8].upper()}",
                network_id=network_id,
                vulnerability_id=vuln.id,
                device_id=device.id,
                action_type=vuln.remediation_action_key,
                title=f"Manual Remediation Required: {vuln.title}",
                expected_changes=expected,
                backup_snapshot=snapshot,
                approval_required=True,
                approved_by_id=user_id if approved_by_admin else None,
                status="failed",
                error_message="Automated remediation not supported for proprietary hardware/legacy module. Follow manual remediation guide.",
            )
            vuln.remediation_status = "manual_required"
            db.add(action)
            actions_created.append(action)
            continue

        if not approved_by_admin:
            action = RemediationAction(
                action_uid=f"REM-{uuid.uuid4().hex[:8].upper()}",
                network_id=network_id,
                vulnerability_id=vuln.id,
                device_id=device.id,
                action_type=vuln.remediation_action_key,
                title=f"Awaiting Approval: {vuln.title}",
                expected_changes=expected,
                backup_snapshot=snapshot,
                approval_required=True,
                status="pending_approval",
            )
            vuln.remediation_status = "in_progress"
            db.add(action)
            actions_created.append(action)
            continue

        success = _apply_fix_to_posture(device, posture, vuln.remediation_action_key)
        action = RemediationAction(
            action_uid=f"REM-{uuid.uuid4().hex[:8].upper()}",
            network_id=network_id,
            vulnerability_id=vuln.id,
            device_id=device.id,
            action_type=vuln.remediation_action_key,
            title=f"Remediate: {vuln.title}",
            expected_changes=expected,
            backup_snapshot=snapshot,
            approval_required=True,
            approved_by_id=user_id,
            status="applied" if success else "failed",
            error_message=None if success else "Unsupported remediation action key.",
            applied_at=now if success else None,
        )
        if success:
            vuln.remediation_status = "in_progress"
            device.risk_score = max(8.0, round(device.risk_score * 0.78, 1))
        else:
            vuln.remediation_status = "failed"
        db.add(action)
        actions_created.append(action)

        db.add(
            SecurityAuditLog(
                network_id=network_id,
                user_id=user_id,
                action="remediation_applied" if success else "remediation_failed",
                target_resource=f"{device.name} ({vuln.vuln_uid})",
                status="success" if success else "failed",
                details=f"{vuln.title} -> {expected[0]}",
            )
        )

    db.commit()
    for a in actions_created:
        db.refresh(a)

    verification = None
    if approved_by_admin and auto_verify and any(a.status == "applied" for a in actions_created):
        verification = verify_network_security(
            db=db,
            network_id=network_id,
            user_id=user_id,
            before_score=before_score,
            remediation_ids=[a.id for a in actions_created if a.status == "applied"],
        )

    return {
        "actions": actions_created,
        "verification": verification,
    }


def verify_network_security(
    db: Session,
    network_id: int,
    user_id: Optional[int],
    before_score: Optional[float] = None,
    remediation_ids: Optional[List[int]] = None,
) -> VerificationResult:
    """Re-runs vulnerability scan, verifies service availability, updates remediation statuses & security score."""
    if before_score is None:
        prev = (
            db.query(SecurityScore)
            .filter(SecurityScore.network_id == network_id)
            .order_by(SecurityScore.calculated_at.desc())
            .first()
        )
        before_score = prev.overall_score if prev else 0.0

    scan = run_vulnerability_scan(db, network_id=network_id, scan_type="verification")
    new_score = calculate_security_score(db, network_id=network_id, persist=True)

    # Check whether applied remediations are genuinely resolved after re-scan
    if remediation_ids:
        applied_actions = db.query(RemediationAction).filter(RemediationAction.id.in_(remediation_ids)).all()
    else:
        applied_actions = (
            db.query(RemediationAction)
            .filter(RemediationAction.network_id == network_id, RemediationAction.status == "applied")
            .all()
        )

    verified_count = 0
    still_open_count = 0
    for act in applied_actions:
        if act.vulnerability_id:
            v = db.query(Vulnerability).filter(Vulnerability.id == act.vulnerability_id).first()
            if v and v.remediation_status == "resolved":
                act.status = "verified"
                verified_count += 1
            else:
                act.status = "failed"
                act.error_message = "Verification scan detected vulnerability still present."
                still_open_count += 1

    devices = db.query(VirtualDevice).filter(VirtualDevice.network_id == network_id).all()
    operational = all(d.status != "isolated" or d.device_type != "gateway" for d in devices)

    checks_total = max(len(devices) * 11, 1)
    checks_failed = scan.vulnerabilities_found
    checks_passed = max(0, checks_total - checks_failed)

    summary = (
        f"Verification scan {scan.scan_uid} completed across {scan.devices_scanned} virtual device(s). "
        f"Security Score moved from {before_score:.1f}/100 to {new_score.overall_score:.1f}/100. "
        f"Remaining open vulnerabilities: {scan.vulnerabilities_found}."
    )

    vr = VerificationResult(
        verify_uid=f"VER-{uuid.uuid4().hex[:8].upper()}",
        network_id=network_id,
        scan_id=scan.id,
        remediation_id=applied_actions[0].id if applied_actions else None,
        before_score=before_score,
        after_score=new_score.overall_score,
        checks_total=checks_total,
        checks_passed=checks_passed,
        checks_failed=checks_failed,
        service_operational=operational,
        summary=summary,
        details={
            "scan_uid": scan.scan_uid,
            "verified_remediations": verified_count,
            "failed_remediations": still_open_count,
            "remaining_vulnerabilities": scan.vulnerabilities_found,
            "category_breakdown": new_score.category_breakdown,
        },
    )
    db.add(vr)
    db.add(
        SecurityAuditLog(
            network_id=network_id,
            user_id=user_id,
            action="security_verification",
            target_resource=scan.scan_uid,
            status="success" if still_open_count == 0 else "partial",
            details=summary,
        )
    )
    db.commit()
    db.refresh(vr)
    return vr


def rollback_remediation(db: Session, remediation_id: int, user_id: Optional[int]) -> Dict[str, Any]:
    action = db.query(RemediationAction).filter(RemediationAction.id == remediation_id).first()
    if not action:
        raise ValueError("Remediation action not found.")
    if not action.backup_snapshot:
        raise ValueError("No backup snapshot available for rollback.")

    device = db.query(VirtualDevice).filter(VirtualDevice.id == action.device_id).first()
    posture = db.query(DevicePosture).filter(DevicePosture.device_id == action.device_id).first()
    if not device or not posture:
        raise ValueError("Associated virtual device not found.")

    snap = action.backup_snapshot
    device.open_ports = list(snap.get("open_ports", device.open_ports))
    device.risk_score = float(snap.get("risk_score", device.risk_score))
    posture.software_packages = dict(snap.get("software_packages", posture.software_packages))
    posture.running_services = list(snap.get("running_services", posture.running_services))
    posture.firewall_enabled = bool(snap.get("firewall_enabled", posture.firewall_enabled))
    posture.firewall_rules = list(snap.get("firewall_rules", posture.firewall_rules))
    posture.password_policy = dict(snap.get("password_policy", posture.password_policy))
    posture.permissions_mode = snap.get("permissions_mode", posture.permissions_mode)
    posture.tls_version = snap.get("tls_version", posture.tls_version)
    posture.access_restricted = bool(snap.get("access_restricted", posture.access_restricted))
    posture.logging_enabled = bool(snap.get("logging_enabled", posture.logging_enabled))
    posture.segmentation_enabled = bool(snap.get("segmentation_enabled", posture.segmentation_enabled))
    posture.file_integrity_monitoring = bool(snap.get("file_integrity_monitoring", posture.file_integrity_monitoring))
    posture.rate_limiting_enabled = bool(snap.get("rate_limiting_enabled", posture.rate_limiting_enabled))
    posture.account_lockout_enabled = bool(snap.get("account_lockout_enabled", posture.account_lockout_enabled))

    action.status = "rolled_back"
    if action.vulnerability_id:
        v = db.query(Vulnerability).filter(Vulnerability.id == action.vulnerability_id).first()
        if v:
            v.remediation_status = "open"
            v.resolved_at = None

    db.add(
        SecurityAuditLog(
            network_id=action.network_id,
            user_id=user_id,
            action="remediation_rolled_back",
            target_resource=action.action_uid,
            status="success",
            details=f"Rolled back '{action.title}' on {device.name}.",
        )
    )
    db.commit()
    verification = verify_network_security(db, network_id=action.network_id, user_id=user_id)
    db.refresh(action)
    return {"action": action, "verification": verification}
