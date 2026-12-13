from __future__ import annotations

import csv
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db
from app.models.entities import SecurityReport, User, VirtualDevice, VirtualNetwork
from app.models.security_entities import (
    MalwareScanResult,
    RemediationAction,
    SecurityAuditLog,
    SecurityFinding,
    SecurityPolicy,
    SecurityScan,
    SecurityScore,
    ThreatResponse,
    VerificationResult,
    Vulnerability,
)
from app.schemas.security_schemas import (
    AIRiskAssessmentRequest,
    ContinuousPolicyUpdateRequest,
    HardenRequest,
    LiveMonitorProbeRequest,
    RemediateRequest,
    RollbackRemediationRequest,
    SecurityScanRequest,
    ThreatResponseRequest,
    VerifySecurityRequest,
    VulnerablePresetRequest,
)
from app.security.auth import get_current_user
from app.security_engine.hardening_and_response import (
    HARDENING_PROFILES,
    apply_hardening_profile,
    execute_threat_response,
    rollback_threat_response,
    trigger_live_monitor_finding,
    undo_hardening,
)
from app.security_engine.malware_scanner import scan_uploaded_file, set_file_quarantine
from app.security_engine.posture import (
    create_vulnerable_preset_network,
    ensure_network_security_state,
)
from app.security_engine.remediation_and_verify import (
    apply_remediations,
    describe_expected_changes,
    rollback_remediation,
    verify_network_security,
)
from app.security_engine.risk_and_score import (
    calculate_security_score,
    compute_ai_risk_assessment,
)
from app.security_engine.vulnerability_scanner import run_vulnerability_scan
from app.simulator.ws_manager import ws_manager

router = APIRouter(prefix="/api/security", tags=["Autonomous Security Engine"])


def _resolve_net(db: Session, network_id: Optional[int]) -> VirtualNetwork:
    net = (
        db.query(VirtualNetwork).filter(VirtualNetwork.id == network_id).first()
        if network_id is not None
        else db.query(VirtualNetwork).filter(VirtualNetwork.is_active.is_(True)).first()
    )
    if not net:
        net = db.query(VirtualNetwork).first()
    if not net:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No active virtual network found.")
    ensure_network_security_state(db, net.id)
    return net


def _serialize_vuln(db: Session, v: Vulnerability) -> dict:
    dev = db.query(VirtualDevice).filter(VirtualDevice.id == v.device_id).first()
    badge = (
        "VERIFIED"
        if v.remediation_status == "resolved"
        else "REMEDIATION IN PROGRESS"
        if v.remediation_status == "in_progress"
        else "ACTION REQUIRED"
        if v.remediation_status in {"manual_required", "failed"}
        else "VULNERABLE"
    )
    return {
        "id": v.id,
        "vuln_uid": v.vuln_uid,
        "scan_id": v.scan_id,
        "network_id": v.network_id,
        "device_id": v.device_id,
        "device_name": dev.name if dev else "Virtual Node",
        "device_ip": dev.ip_address if dev else "N/A",
        "cve_id": v.cve_id,
        "cvss_score": v.cvss_score,
        "standard_ref": v.standard_ref,
        "category": v.category,
        "title": v.title,
        "description": v.description,
        "evidence": v.evidence,
        "severity": v.severity,
        "risk_score": v.risk_score,
        "possible_impact": v.possible_impact,
        "recommended_fix": v.recommended_fix,
        "auto_fix_supported": v.auto_fix_supported,
        "remediation_action_key": v.remediation_action_key,
        "expected_changes": describe_expected_changes(v.remediation_action_key),
        "remediation_status": v.remediation_status,
        "status_badge": badge,
        "detected_at": v.detected_at.isoformat() if v.detected_at else None,
        "resolved_at": v.resolved_at.isoformat() if v.resolved_at else None,
    }


@router.post("/vulnerable-preset", status_code=status.HTTP_201_CREATED)
def create_vulnerable_lab(
    payload: VulnerablePresetRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = create_vulnerable_preset_network(
        db=db,
        owner_id=current_user.id,
        name=payload.name.strip(),
        include_unsupported_check=payload.include_unsupported_check,
    )
    scan = run_vulnerability_scan(db, net.id, scan_type="full")
    score = calculate_security_score(db, net.id, persist=True)
    db.add(
        SecurityAuditLog(
            network_id=net.id,
            user_id=current_user.id,
            action="vulnerable_lab_created",
            target_resource=net.name,
            status="success",
            details=f"Created vulnerable lab with {scan.vulnerabilities_found} findings; initial score {score.overall_score}/100.",
        )
    )
    db.commit()
    return {
        "network_id": net.id,
        "network_name": net.name,
        "scan_uid": scan.scan_uid,
        "vulnerabilities_found": scan.vulnerabilities_found,
        "security_score": score.overall_score,
    }


@router.post("/scan")
async def trigger_security_scan(
    payload: SecurityScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, payload.network_id)
    scan = run_vulnerability_scan(db, network_id=net.id, scan_type=payload.scan_type)
    score = calculate_security_score(db, network_id=net.id, persist=True)
    db.add(
        SecurityAuditLog(
            network_id=net.id,
            user_id=current_user.id,
            action="security_scan_completed",
            target_resource=scan.scan_uid,
            status="success",
            details=f"Scanned {scan.devices_scanned} device(s), found {scan.vulnerabilities_found} open issues. Score: {score.overall_score}/100.",
        )
    )
    db.commit()
    await ws_manager.broadcast(
        {
            "type": "security_scan_completed",
            "network_id": net.id,
            "scan_uid": scan.scan_uid,
            "vulnerabilities_found": scan.vulnerabilities_found,
            "overall_score": score.overall_score,
        }
    )
    return {
        "scan": {
            "id": scan.id,
            "scan_uid": scan.scan_uid,
            "network_id": scan.network_id,
            "scan_type": scan.scan_type,
            "status": scan.status,
            "devices_scanned": scan.devices_scanned,
            "vulnerabilities_found": scan.vulnerabilities_found,
            "critical_count": scan.critical_count,
            "high_count": scan.high_count,
            "medium_count": scan.medium_count,
            "low_count": scan.low_count,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        },
        "score": {
            "overall_score": score.overall_score,
            "previous_score": score.previous_score,
            "improvement_pct": score.improvement_pct,
        },
    }


@router.get("/scan-results")
def get_scan_results(
    network_id: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    scans = (
        db.query(SecurityScan)
        .filter(SecurityScan.network_id == net.id)
        .order_by(SecurityScan.started_at.desc())
        .limit(20)
        .all()
    )
    return [
        {
            "id": s.id,
            "scan_uid": s.scan_uid,
            "scan_type": s.scan_type,
            "status": s.status,
            "devices_scanned": s.devices_scanned,
            "vulnerabilities_found": s.vulnerabilities_found,
            "critical_count": s.critical_count,
            "high_count": s.high_count,
            "medium_count": s.medium_count,
            "low_count": s.low_count,
            "started_at": s.started_at.isoformat() if s.started_at else None,
            "completed_at": s.completed_at.isoformat() if s.completed_at else None,
        }
        for s in scans
    ]


@router.get("/vulnerabilities")
def get_vulnerabilities(
    network_id: Optional[int] = None,
    status_filter: Optional[str] = None,
    severity: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    query = db.query(Vulnerability).filter(Vulnerability.network_id == net.id)
    if status_filter:
        query = query.filter(Vulnerability.remediation_status == status_filter)
    if severity:
        query = query.filter(Vulnerability.severity == severity)
    items = query.order_by(Vulnerability.risk_score.desc(), Vulnerability.detected_at.desc()).all()
    return [_serialize_vuln(db, v) for v in items]


@router.post("/remediate")
def remediate_vulnerabilities(
    payload: RemediateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, payload.network_id)
    try:
        res = apply_remediations(
            db=db,
            network_id=net.id,
            vulnerability_ids=payload.vulnerability_ids,
            user_id=current_user.id,
            approved_by_admin=payload.approved_by_admin,
            auto_verify=payload.auto_verify,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    vr = res["verification"]
    return {
        "actions": [
            {
                "id": a.id,
                "action_uid": a.action_uid,
                "vulnerability_id": a.vulnerability_id,
                "title": a.title,
                "expected_changes": a.expected_changes,
                "status": a.status,
                "error_message": a.error_message,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in res["actions"]
        ],
        "verification": {
            "verify_uid": vr.verify_uid,
            "before_score": vr.before_score,
            "after_score": vr.after_score,
            "checks_passed": vr.checks_passed,
            "checks_failed": vr.checks_failed,
            "service_operational": vr.service_operational,
            "summary": vr.summary,
        }
        if vr
        else None,
    }


@router.post("/remediate/rollback")
def rollback_remediation_endpoint(
    payload: RollbackRemediationRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        res = rollback_remediation(db, payload.remediation_id, current_user.id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    act = res["action"]
    vr = res["verification"]
    return {
        "rolled_back": True,
        "action_uid": act.action_uid,
        "status": act.status,
        "after_score": vr.after_score,
        "summary": vr.summary,
    }


@router.get("/remediations")
def list_remediations(
    network_id: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    items = (
        db.query(RemediationAction)
        .filter(RemediationAction.network_id == net.id)
        .order_by(RemediationAction.created_at.desc())
        .limit(50)
        .all()
    )
    return [
        {
            "id": a.id,
            "action_uid": a.action_uid,
            "vulnerability_id": a.vulnerability_id,
            "device_id": a.device_id,
            "action_type": a.action_type,
            "title": a.title,
            "expected_changes": a.expected_changes,
            "status": a.status,
            "error_message": a.error_message,
            "has_backup": bool(a.backup_snapshot),
            "created_at": a.created_at.isoformat() if a.created_at else None,
            "applied_at": a.applied_at.isoformat() if a.applied_at else None,
        }
        for a in items
    ]


@router.get("/hardening-profiles")
def get_hardening_profiles(
    network_id: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    policy = ensure_network_security_state(db, net.id)
    return {
        "active_profile": policy.active_profile,
        "can_undo": bool(policy.previous_snapshot and policy.previous_snapshot.get("devices")),
        "profiles": HARDENING_PROFILES,
    }


@router.post("/harden")
def harden_network(
    payload: HardenRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, payload.network_id)
    try:
        res = apply_hardening_profile(
            db=db,
            network_id=net.id,
            profile=payload.profile,
            user_id=current_user.id,
            preview_only=payload.preview_only,
            approved_by_admin=payload.approved_by_admin,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    if res.get("preview"):
        return res

    vr: VerificationResult = res["verification"]
    return {
        "preview": False,
        "applied": True,
        "profile": res["profile"],
        "profile_name": res["profile_name"],
        "proposed_changes": res["proposed_changes"],
        "verification": {
            "verify_uid": vr.verify_uid,
            "before_score": vr.before_score,
            "after_score": vr.after_score,
            "checks_passed": vr.checks_passed,
            "checks_failed": vr.checks_failed,
            "service_operational": vr.service_operational,
            "summary": vr.summary,
        },
    }


@router.post("/harden/undo")
def undo_network_hardening(
    network_id: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    try:
        res = undo_hardening(db, net.id, current_user.id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    vr: VerificationResult = res["verification"]
    return {
        "rolled_back": True,
        "active_profile": res["active_profile"],
        "after_score": vr.after_score,
        "summary": vr.summary,
    }


@router.post("/verify")
def verify_security_endpoint(
    payload: VerifySecurityRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, payload.network_id)
    vr = verify_network_security(
        db=db,
        network_id=net.id,
        user_id=current_user.id,
        remediation_ids=[payload.remediation_id] if payload.remediation_id else None,
    )
    return {
        "id": vr.id,
        "verify_uid": vr.verify_uid,
        "before_score": vr.before_score,
        "after_score": vr.after_score,
        "checks_total": vr.checks_total,
        "checks_passed": vr.checks_passed,
        "checks_failed": vr.checks_failed,
        "service_operational": vr.service_operational,
        "summary": vr.summary,
        "details": vr.details,
        "verified_at": vr.verified_at.isoformat() if vr.verified_at else None,
    }


@router.get("/verifications")
def list_verifications(
    network_id: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    items = (
        db.query(VerificationResult)
        .filter(VerificationResult.network_id == net.id)
        .order_by(VerificationResult.verified_at.desc())
        .limit(20)
        .all()
    )
    return [
        {
            "id": v.id,
            "verify_uid": v.verify_uid,
            "before_score": v.before_score,
            "after_score": v.after_score,
            "checks_total": v.checks_total,
            "checks_passed": v.checks_passed,
            "checks_failed": v.checks_failed,
            "service_operational": v.service_operational,
            "summary": v.summary,
            "details": v.details,
            "verified_at": v.verified_at.isoformat() if v.verified_at else None,
        }
        for v in items
    ]


@router.get("/score")
def get_security_score(
    network_id: Optional[int] = None,
    recalculate: bool = False,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    latest = (
        db.query(SecurityScore)
        .filter(SecurityScore.network_id == net.id)
        .order_by(SecurityScore.calculated_at.desc())
        .first()
    )
    if not latest or recalculate:
        latest = calculate_security_score(db, network_id=net.id, persist=True)

    return {
        "network_id": net.id,
        "network_name": net.name,
        "overall_score": latest.overall_score,
        "previous_score": latest.previous_score,
        "improvement_pct": latest.improvement_pct,
        "category_breakdown": latest.category_breakdown,
        "weights_config": latest.weights_config,
        "remaining_vulnerabilities": latest.remaining_vulnerabilities,
        "unresolved_critical": latest.unresolved_critical,
        "failed_checks": latest.failed_checks,
        "unverified_checks": latest.unverified_checks,
        "all_checks_passed": latest.all_checks_passed,
        "recommendations": latest.recommendations,
        "disclaimer": latest.disclaimer,
        "calculated_at": latest.calculated_at.isoformat() if latest.calculated_at else None,
    }


@router.get("/recommendations")
def get_security_recommendations(
    network_id: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    score = calculate_security_score(db, network_id=net.id, persist=False)
    open_vulns = (
        db.query(Vulnerability)
        .filter(
            Vulnerability.network_id == net.id,
            Vulnerability.remediation_status.in_(["open", "manual_required", "failed"]),
        )
        .order_by(Vulnerability.risk_score.desc())
        .limit(10)
        .all()
    )
    return {
        "overall_score": score.overall_score,
        "recommendations": score.recommendations,
        "top_priority_fixes": [_serialize_vuln(db, v) for v in open_vulns],
    }


@router.get("/history")
def get_security_history(
    network_id: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    scores = (
        db.query(SecurityScore)
        .filter(SecurityScore.network_id == net.id)
        .order_by(SecurityScore.calculated_at.desc())
        .limit(25)
        .all()
    )
    logs = (
        db.query(SecurityAuditLog)
        .filter(SecurityAuditLog.network_id == net.id)
        .order_by(SecurityAuditLog.created_at.desc())
        .limit(50)
        .all()
    )
    return {
        "score_timeline": [
            {
                "score": s.overall_score,
                "remaining_vulnerabilities": s.remaining_vulnerabilities,
                "timestamp": s.calculated_at.isoformat() if s.calculated_at else None,
                "label": s.calculated_at.strftime("%H:%M:%S") if s.calculated_at else "",
            }
            for s in reversed(scores)
        ],
        "audit_logs": [
            {
                "id": l.id,
                "action": l.action,
                "target_resource": l.target_resource,
                "status": l.status,
                "details": l.details,
                "created_at": l.created_at.isoformat() if l.created_at else None,
            }
            for l in logs
        ],
    }


# ---- Malware Scanner ----
@router.post("/malware/scan")
async def scan_malware_upload(
    file: UploadFile = File(...),
    network_id: Optional[int] = Form(default=None),
    auto_quarantine: bool = Form(default=False),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    content = await file.read()
    try:
        rec = scan_uploaded_file(
            db=db,
            filename=file.filename or "upload.bin",
            content=content,
            network_id=net.id,
            user_id=current_user.id,
            auto_quarantine=auto_quarantine,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    db.add(
        SecurityAuditLog(
            network_id=net.id,
            user_id=current_user.id,
            action="malware_file_scanned",
            target_resource=rec.file_name,
            status=rec.scan_status,
            details=f"SHA-256: {rec.sha256_hash[:16]}... | {rec.detection_reason}",
        )
    )
    db.commit()
    calculate_security_score(db, network_id=net.id, persist=True)
    return {
        "id": rec.id,
        "scan_uid": rec.scan_uid,
        "file_name": rec.file_name,
        "sha256_hash": rec.sha256_hash,
        "file_type": rec.file_type,
        "file_size_bytes": rec.file_size_bytes,
        "scan_status": rec.scan_status,
        "detection_reason": rec.detection_reason,
        "risk_level": rec.risk_level,
        "recommended_action": rec.recommended_action,
        "static_indicators": rec.static_indicators,
        "quarantined": rec.quarantined,
        "scanned_at": rec.scanned_at.isoformat() if rec.scanned_at else None,
    }


@router.get("/malware/results")
def list_malware_results(
    network_id: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    rows = (
        db.query(MalwareScanResult)
        .filter(MalwareScanResult.network_id == net.id)
        .order_by(MalwareScanResult.scanned_at.desc())
        .limit(40)
        .all()
    )
    return [
        {
            "id": r.id,
            "scan_uid": r.scan_uid,
            "file_name": r.file_name,
            "sha256_hash": r.sha256_hash,
            "file_type": r.file_type,
            "file_size_bytes": r.file_size_bytes,
            "scan_status": r.scan_status,
            "detection_reason": r.detection_reason,
            "risk_level": r.risk_level,
            "recommended_action": r.recommended_action,
            "static_indicators": r.static_indicators,
            "quarantined": r.quarantined,
            "scanned_at": r.scanned_at.isoformat() if r.scanned_at else None,
        }
        for r in rows
    ]


@router.post("/malware/{scan_id}/quarantine")
def quarantine_malware_file(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        rec = set_file_quarantine(db, scan_id, quarantine=True)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    if rec.network_id:
        db.add(
            SecurityAuditLog(
                network_id=rec.network_id,
                user_id=current_user.id,
                action="malware_file_quarantined",
                target_resource=rec.file_name,
                status="success",
                details=f"Quarantined {rec.scan_uid}.",
            )
        )
        db.commit()
        calculate_security_score(db, rec.network_id, persist=True)
    return {"id": rec.id, "scan_status": rec.scan_status, "quarantined": rec.quarantined}


@router.post("/malware/{scan_id}/restore")
def restore_malware_file(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        rec = set_file_quarantine(db, scan_id, quarantine=False)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    if rec.network_id:
        db.add(
            SecurityAuditLog(
                network_id=rec.network_id,
                user_id=current_user.id,
                action="malware_file_restored",
                target_resource=rec.file_name,
                status="success",
                details=f"Admin restored {rec.scan_uid} from quarantine.",
            )
        )
        db.commit()
        calculate_security_score(db, rec.network_id, persist=True)
    return {"id": rec.id, "scan_status": rec.scan_status, "quarantined": rec.quarantined}


# ---- AI Risk Analysis & Live Activity Monitor ----
@router.post("/ai-risk")
def run_ai_risk_analysis(
    payload: AIRiskAssessmentRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, payload.network_id)
    features = {
        "packet_rate": payload.packet_rate,
        "failed_login_count": payload.failed_login_count,
        "connection_frequency": payload.connection_frequency,
        "unusual_port_count": payload.unusual_port_count,
        "data_transfer_mb": payload.data_transfer_mb,
        "session_frequency": payload.session_frequency,
        "behavior_deviation": payload.behavior_deviation,
    }
    return compute_ai_risk_assessment(db, net.id, payload.device_id, features)


@router.get("/monitor/events")
def list_monitor_events(
    network_id: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    events = (
        db.query(SecurityFinding)
        .filter(SecurityFinding.network_id == net.id)
        .order_by(SecurityFinding.detected_at.desc())
        .limit(40)
        .all()
    )
    devices = {d.id: d for d in db.query(VirtualDevice).filter(VirtualDevice.network_id == net.id).all()}
    return [
        {
            "id": e.id,
            "event_uid": e.event_uid,
            "device_id": e.device_id,
            "device_name": devices[e.device_id].name if e.device_id in devices else "Virtual Subnet",
            "device_ip": devices[e.device_id].ip_address if e.device_id in devices else "N/A",
            "activity_type": e.activity_type,
            "severity": e.severity,
            "risk_score": e.risk_score,
            "model_confidence": e.model_confidence,
            "assessment_score": e.assessment_score,
            "explanation": e.explanation,
            "recommended_response": e.recommended_response,
            "status": e.status,
            "detected_at": e.detected_at.isoformat() if e.detected_at else None,
        }
        for e in events
    ]


@router.post("/monitor/probe")
async def trigger_monitor_probe(
    payload: LiveMonitorProbeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, payload.network_id)
    res = trigger_live_monitor_finding(
        db=db,
        network_id=net.id,
        device_id=payload.device_id,
        activity_type=payload.activity_type,
        intensity=payload.intensity,
        user_id=current_user.id,
    )
    finding: SecurityFinding = res["finding"]
    dev = db.query(VirtualDevice).filter(VirtualDevice.id == finding.device_id).first() if finding.device_id else None
    event_payload = {
        "type": "live_security_event",
        "network_id": net.id,
        "event": {
            "id": finding.id,
            "event_uid": finding.event_uid,
            "device_id": finding.device_id,
            "device_name": dev.name if dev else "Virtual Subnet",
            "device_ip": dev.ip_address if dev else "N/A",
            "activity_type": finding.activity_type,
            "severity": finding.severity,
            "risk_score": finding.risk_score,
            "explanation": finding.explanation,
            "recommended_response": finding.recommended_response,
            "status": finding.status,
            "detected_at": finding.detected_at.isoformat() if finding.detected_at else None,
        },
    }
    await ws_manager.broadcast(event_payload)
    return {
        "event": event_payload["event"],
        "auto_response_triggered": bool(res["auto_response"]),
    }


@router.post("/threat-response")
def run_threat_response(
    payload: ThreatResponseRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, payload.network_id)
    resp = execute_threat_response(
        db=db,
        network_id=net.id,
        finding_id=payload.finding_id,
        device_id=payload.device_id,
        action_type=payload.action_type,
        user_id=current_user.id,
        approved_by_admin=payload.approved_by_admin,
        mode=payload.mode,
    )
    return {
        "id": resp.id,
        "response_uid": resp.response_uid,
        "action_type": resp.action_type,
        "mode": resp.mode,
        "status": resp.status,
        "notes": resp.notes,
        "executed_at": resp.executed_at.isoformat() if resp.executed_at else None,
    }


@router.post("/threat-response/{response_id}/rollback")
def rollback_threat_response_endpoint(
    response_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    try:
        resp = rollback_threat_response(db, response_id, current_user.id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return {"id": resp.id, "response_uid": resp.response_uid, "status": resp.status}


@router.get("/threat-responses")
def list_threat_responses(
    network_id: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    rows = (
        db.query(ThreatResponse)
        .filter(ThreatResponse.network_id == net.id)
        .order_by(ThreatResponse.executed_at.desc())
        .limit(30)
        .all()
    )
    return [
        {
            "id": r.id,
            "response_uid": r.response_uid,
            "action_type": r.action_type,
            "mode": r.mode,
            "status": r.status,
            "notes": r.notes,
            "executed_at": r.executed_at.isoformat() if r.executed_at else None,
        }
        for r in rows
    ]


@router.get("/policy")
def get_security_policy(
    network_id: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    policy = ensure_network_security_state(db, net.id)
    return {
        "network_id": net.id,
        "active_profile": policy.active_profile,
        "continuous_monitoring_enabled": policy.continuous_monitoring_enabled,
        "scan_interval_seconds": policy.scan_interval_seconds,
        "auto_response_mode": policy.auto_response_mode,
        "response_rules": policy.response_rules,
        "score_weights": policy.score_weights,
        "last_continuous_scan_at": policy.last_continuous_scan_at.isoformat() if policy.last_continuous_scan_at else None,
    }


@router.put("/policy")
def update_security_policy(
    payload: ContinuousPolicyUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, payload.network_id)
    policy = ensure_network_security_state(db, net.id)
    if payload.continuous_monitoring_enabled is not None:
        policy.continuous_monitoring_enabled = payload.continuous_monitoring_enabled
    if payload.scan_interval_seconds is not None:
        policy.scan_interval_seconds = payload.scan_interval_seconds
    if payload.auto_response_mode is not None:
        policy.auto_response_mode = payload.auto_response_mode
    if payload.response_rules is not None:
        policy.response_rules = payload.response_rules
    if payload.score_weights is not None:
        policy.score_weights = payload.score_weights

    db.add(
        SecurityAuditLog(
            network_id=net.id,
            user_id=current_user.id,
            action="security_policy_updated",
            target_resource=net.name,
            status="success",
            details=f"Continuous monitoring={policy.continuous_monitoring_enabled}, mode={policy.auto_response_mode}",
        )
    )
    db.commit()
    db.refresh(policy)
    calculate_security_score(db, net.id, persist=True)
    return {
        "updated": True,
        "continuous_monitoring_enabled": policy.continuous_monitoring_enabled,
        "scan_interval_seconds": policy.scan_interval_seconds,
        "auto_response_mode": policy.auto_response_mode,
    }


@router.post("/reports/generate", status_code=status.HTTP_201_CREATED)
def generate_autonomous_security_report(
    network_id: Optional[int] = None,
    title: str = "CYBER TWIN Autonomous Security Improvement Report",
    report_format: str = "pdf",
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    settings = get_settings()
    score = calculate_security_score(db, net.id, persist=False)
    vulns = db.query(Vulnerability).filter(Vulnerability.network_id == net.id).all()
    malware = db.query(MalwareScanResult).filter(MalwareScanResult.network_id == net.id).all()
    verifications = (
        db.query(VerificationResult)
        .filter(VerificationResult.network_id == net.id)
        .order_by(VerificationResult.verified_at.desc())
        .limit(10)
        .all()
    )

    report_uid = f"SEC-{uuid.uuid4().hex[:8].upper()}"
    ext = "csv" if report_format == "csv" else "pdf"
    filename = f"{report_uid}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.{ext}"
    file_path = settings.reports_dir / filename

    if ext == "csv":
        with open(file_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["CYBER TWIN AUTONOMOUS SECURITY IMPROVEMENT REPORT"])
            writer.writerow(["Title", title, "Network", net.name])
            writer.writerow(["Current Security Score", f"{score.overall_score}/100", "Remaining Open Vulnerabilities", score.remaining_vulnerabilities])
            writer.writerow([])
            writer.writerow(["VULNERABILITIES"])
            writer.writerow(["UID", "Title", "Severity", "CVSS", "Status", "Auto-Fix Supported", "Evidence"])
            for v in vulns:
                writer.writerow([v.vuln_uid, v.title, v.severity, v.cvss_score, v.remediation_status, v.auto_fix_supported, v.evidence])
            writer.writerow([])
            writer.writerow(["VERIFICATIONS"])
            writer.writerow(["UID", "Before Score", "After Score", "Checks Passed", "Checks Failed", "Summary"])
            for vr in verifications:
                writer.writerow([vr.verify_uid, vr.before_score, vr.after_score, vr.checks_passed, vr.checks_failed, vr.summary])
    else:
        doc = SimpleDocTemplate(str(file_path), pagesize=letter, topMargin=0.6 * inch, bottomMargin=0.6 * inch)
        styles = getSampleStyleSheet()
        h2 = ParagraphStyle("SecH2", parent=styles["Heading2"], textColor=colors.HexColor("#0F172A"))
        body = ParagraphStyle("SecBody", parent=styles["Normal"], fontSize=9.5, leading=13)
        story = [
            Paragraph(f"<b>{title}</b>", styles["Title"]),
            Paragraph(f"Virtual Network: <b>{net.name}</b> ({net.subnet_cidr}) | Overall Score: <b>{score.overall_score}/100</b>", body),
            Paragraph(score.disclaimer, body),
            Spacer(1, 10),
            Paragraph("1. Category Score Breakdown", h2),
        ]
        cat_rows = [["Category", "Earned", "Max Weight"]]
        for k, val in (score.category_breakdown or {}).items():
            cat_rows.append([k.replace("_", " ").title(), str(val["score"]), str(val["max"])])
        ct = Table(cat_rows, colWidths=[3.0 * inch, 1.5 * inch, 1.5 * inch])
        ct.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E222B")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#00FFCC")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ]))
        story.extend([ct, Spacer(1, 10), Paragraph("2. Vulnerability & Remediation Status", h2)])

        if vulns:
            v_rows = [["UID", "Finding", "Severity", "Status", "Auto-Fix"]]
            for v in vulns[:18]:
                v_rows.append([v.vuln_uid, v.title[:34], v.severity, v.remediation_status, "Yes" if v.auto_fix_supported else "Manual"])
            vt = Table(v_rows, colWidths=[1.0 * inch, 2.7 * inch, 0.85 * inch, 1.1 * inch, 0.85 * inch])
            vt.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E222B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
            ]))
            story.extend([vt, Spacer(1, 10)])
        else:
            story.append(Paragraph("No vulnerabilities recorded.", body))

        story.append(Paragraph("3. Verification & Malware Summary", h2))
        story.append(Paragraph(f"Files Scanned: <b>{len(malware)}</b> | Verification Runs: <b>{len(verifications)}</b>", body))
        if verifications:
            vr_rows = [["Verify UID", "Before Score", "After Score", "Passed / Total", "Service OK"]]
            for vr in verifications[:8]:
                vr_rows.append([vr.verify_uid, str(vr.before_score), str(vr.after_score), f"{vr.checks_passed}/{vr.checks_total}", str(vr.service_operational)])
            vrt = Table(vr_rows, colWidths=[1.1 * inch, 1.2 * inch, 1.2 * inch, 1.5 * inch, 1.1 * inch])
            vrt.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E222B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
            ]))
            story.append(vrt)

        doc.build(story)

    report = SecurityReport(
        report_uid=report_uid,
        title=title,
        network_id=net.id,
        created_by_id=current_user.id,
        report_format=ext,
        file_path=str(file_path),
        summary_data={
            "overall_score": score.overall_score,
            "remaining_vulnerabilities": score.remaining_vulnerabilities,
            "type": "autonomous_security",
        },
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return {
        "id": report.id,
        "report_uid": report.report_uid,
        "title": report.title,
        "report_format": report.report_format,
        "summary_data": report.summary_data,
        "created_at": report.created_at.isoformat(),
    }
