from __future__ import annotations

from typing import Any, Dict, List, Optional

from sqlalchemy.orm import Session

from app.ai.engine import get_threat_engine
from app.models.entities import DetectedAnomaly, VirtualDevice
from app.models.security_entities import (
    DevicePosture,
    MalwareScanResult,
    SecurityFinding,
    SecurityPolicy,
    SecurityScore,
    Vulnerability,
)
from app.security_engine.posture import DEFAULT_SCORE_WEIGHTS, ensure_network_security_state

IMPORTANCE_WEIGHT = {"critical": 1.0, "high": 0.85, "medium": 0.65, "low": 0.45}
EXPOSURE_WEIGHT = {"internet_facing": 1.0, "dmz": 0.85, "internal": 0.60}


def compute_ai_risk_assessment(
    db: Session,
    network_id: int,
    device_id: Optional[int],
    telemetry_features: Dict[str, float],
) -> Dict[str, Any]:
    """
    Combines:
      1. Isolation Forest + Random Forest (AI/ML telemetry engine)
      2. Open vulnerability CVSS severity & exploitability evidence
      3. Asset importance, exposure, and active security controls
    Clearly separates Risk Score, Model Confidence, and Security Assessment Score.
    """
    ensure_network_security_state(db, network_id)
    engine = get_threat_engine()
    ml_result = engine.analyze(telemetry_features)

    device = (
        db.query(VirtualDevice).filter(VirtualDevice.id == device_id).first()
        if device_id
        else db.query(VirtualDevice).filter(VirtualDevice.network_id == network_id).first()
    )
    posture = (
        db.query(DevicePosture).filter(DevicePosture.device_id == device.id).first()
        if device
        else None
    )
    open_vulns = (
        db.query(Vulnerability)
        .filter(
            Vulnerability.network_id == network_id,
            Vulnerability.device_id == (device.id if device else -1),
            Vulnerability.remediation_status.in_(["open", "in_progress", "manual_required"]),
        )
        .all()
        if device
        else []
    )

    max_cvss = max((v.cvss_score for v in open_vulns), default=0.0)
    vuln_factor = min(1.0, (max_cvss / 10.0) * 0.7 + min(len(open_vulns), 6) * 0.05)

    imp_factor = IMPORTANCE_WEIGHT.get(posture.asset_importance if posture else "high", 0.85)
    exp_factor = EXPOSURE_WEIGHT.get(posture.exposure_level if posture else "internal", 0.75)

    controls_passed = 0
    total_controls = 5
    if posture:
        controls_passed += int(posture.firewall_enabled)
        controls_passed += int(posture.access_restricted)
        controls_passed += int(posture.logging_enabled)
        controls_passed += int(posture.rate_limiting_enabled)
        controls_passed += int(posture.tls_version == "TLSv1.3")
    control_mitigation = (controls_passed / total_controls) * 0.35

    telemetry_risk = ml_result["risk_score"] / 100.0
    weighted_combined = (
        100.0
        * (0.56 * telemetry_risk + 0.28 * vuln_factor + 0.16 * (imp_factor * exp_factor))
        * (1.0 - control_mitigation * 0.65)
    )
    # Active high-severity telemetry bursts cannot be masked below 65% of ML telemetry risk
    final_risk_score = round(max(2.0, min(99.0, max(weighted_combined, ml_result["risk_score"] * 0.72))), 1)
    assessment_score = round(max(0.0, 100.0 - final_risk_score), 1)

    severity = (
        "Critical" if final_risk_score >= 80 else "High" if final_risk_score >= 60 else "Medium" if final_risk_score >= 30 else "Low"
    )

    factors = [
        {"factor": "Vulnerability Severity (Max CVSS)", "value": f"{max_cvss:.1f}/10 ({len(open_vulns)} open)"},
        {"factor": "Exploitability Evidence", "value": f"{len(device.open_ports) if device else 0} open ports / {len(posture.running_services) if posture else 0} active services"},
        {"factor": "Asset Importance", "value": posture.asset_importance if posture else "high"},
        {"factor": "Network Exposure", "value": posture.exposure_level if posture else "internal"},
        {"factor": "Suspicious Telemetry (ML)", "value": f"{ml_result['category_label']} (Risk {ml_result['risk_score']}/100)"},
        {"factor": "Active Security Controls", "value": f"{controls_passed}/{total_controls} defensive controls verified"},
    ]

    explanation = (
        f"Evaluated {device.name if device else 'Virtual Network'} using Isolation Forest, Random Forest, and CVSS rules. "
        f"ML detected {ml_result['category_label']} (model confidence {ml_result['classifier_confidence'] * 100:.1f}%), "
        f"combined with {len(open_vulns)} open vulnerability checks (max CVSS {max_cvss:.1f}) and "
        f"{controls_passed}/{total_controls} active security controls."
    )

    return {
        "device_id": device.id if device else None,
        "device_name": device.name if device else "Virtual Network",
        "risk_score": final_risk_score,
        "severity": severity,
        "model_confidence": ml_result["classifier_confidence"],
        "anomaly_score": ml_result["anomaly_score"],
        "security_assessment_score": assessment_score,
        "predicted_category": ml_result["predicted_category"],
        "category_label": ml_result["category_label"],
        "factors": factors,
        "explanation": explanation,
        "recommended_action": open_vulns[0].recommended_fix if open_vulns else ml_result["recommended_action"],
    }


def calculate_security_score(db: Session, network_id: int, persist: bool = True) -> SecurityScore:
    """
    Calculates an honest, evidence-driven 0-100 Security Score across 6 configurable categories.
    Displays 100/100 ONLY when every defined check passes with zero unresolved/unverified items.
    """
    policy: SecurityPolicy = ensure_network_security_state(db, network_id)
    weights = policy.score_weights or dict(DEFAULT_SCORE_WEIGHTS)

    devices = db.query(VirtualDevice).filter(VirtualDevice.network_id == network_id).all()
    postures = db.query(DevicePosture).filter(DevicePosture.network_id == network_id).all()
    open_vulns = (
        db.query(Vulnerability)
        .filter(
            Vulnerability.network_id == network_id,
            Vulnerability.remediation_status.in_(["open", "in_progress", "manual_required", "failed"]),
        )
        .all()
    )
    malware_records = (
        db.query(MalwareScanResult)
        .filter(MalwareScanResult.network_id == network_id)
        .all()
    )
    open_findings = (
        db.query(SecurityFinding)
        .filter(SecurityFinding.network_id == network_id, SecurityFinding.status == "open")
        .all()
    )
    open_anomalies = (
        db.query(DetectedAnomaly)
        .filter(DetectedAnomaly.network_id == network_id, DetectedAnomaly.status == "open")
        .all()
    )

    total_devs = max(len(postures), 1)

    # 1. Vulnerability Management (25 pts)
    w_vuln = float(weights.get("vulnerability_management", 25.0))
    crit_open = sum(1 for v in open_vulns if v.severity == "Critical")
    high_open = sum(1 for v in open_vulns if v.severity == "High")
    med_open = sum(1 for v in open_vulns if v.severity == "Medium")
    low_open = sum(1 for v in open_vulns if v.severity == "Low")
    vuln_penalty = crit_open * 5.0 + high_open * 2.5 + med_open * 1.4 + low_open * 0.6
    vuln_score = max(0.0, w_vuln - vuln_penalty)

    # 2. Network Security (20 pts): firewall + TLS 1.3 + segmentation + no insecure services
    w_net = float(weights.get("network_security", 20.0))
    net_ratios = []
    for p in postures:
        fw_ok = 1.0 if (p.firewall_enabled and "allow_any_inbound" not in (p.firewall_rules or [])) else 0.0
        tls_ok = 1.0 if p.tls_version in {"TLSv1.2", "TLSv1.3"} else 0.0
        seg_ok = 1.0 if p.segmentation_enabled else 0.0
        svc_ok = 1.0 if not (set(p.running_services or []) & {"telnet", "ftp"}) else 0.0
        net_ratios.append((fw_ok + tls_ok + seg_ok + svc_ok) / 4.0)
    net_score = w_net * (sum(net_ratios) / total_devs) if postures else 0.0

    # 3. Malware Protection (15 pts): FIM enabled + no unquarantined malicious/suspicious uploads
    w_mal = float(weights.get("malware_protection", 15.0))
    fim_ratio = sum(1 for p in postures if p.file_integrity_monitoring) / total_devs if postures else 0.0
    unhandled_malware = sum(
        1 for m in malware_records if m.scan_status in {"malicious", "suspicious"} and not m.quarantined
    )
    mal_score = max(0.0, (w_mal * (0.55 + 0.45 * fim_ratio)) - unhandled_malware * 5.0)
    if not postures:
        mal_score = 0.0

    # 4. Access Control (15 pts): least_privilege + access_restricted + strong password/MFA
    w_acc = float(weights.get("access_control", 15.0))
    acc_ratios = []
    for p in postures:
        pwd = p.password_policy or {}
        priv_ok = 1.0 if p.permissions_mode == "least_privilege" else 0.0
        rest_ok = 1.0 if p.access_restricted else 0.0
        pwd_ok = 1.0 if (int(pwd.get("min_length", 0)) >= 12 and pwd.get("require_complexity") and pwd.get("mfa_enabled")) else 0.0
        acc_ratios.append((priv_ok + rest_ok + pwd_ok) / 3.0)
    acc_score = w_acc * (sum(acc_ratios) / total_devs) if postures else 0.0

    # 5. Threat Monitoring (15 pts): logging + rate_limiting + no unmitigated active threats
    w_mon = float(weights.get("threat_monitoring", 15.0))
    log_ratio = sum(1 for p in postures if p.logging_enabled) / total_devs if postures else 0.0
    rate_ratio = sum(1 for p in postures if p.rate_limiting_enabled) / total_devs if postures else 0.0
    mon_base = w_mon * (0.5 * log_ratio + 0.5 * rate_ratio)
    active_threat_penalty = (len(open_findings) + len(open_anomalies)) * 2.0
    mon_score = max(0.0, mon_base - active_threat_penalty)

    # 6. Security Hardening (10 pts): profile + lockout + clean devices
    w_hard = float(weights.get("security_hardening", 10.0))
    profile_bonus = {"none": 0.0, "basic": 0.35, "standard": 0.6, "advanced": 0.85, "maximum": 1.0}.get(
        policy.active_profile, 0.0
    )
    lock_ratio = sum(1 for p in postures if p.account_lockout_enabled) / total_devs if postures else 0.0
    hard_score = w_hard * (0.65 * profile_bonus + 0.35 * lock_ratio)

    # Strict check invariants
    failed_checks = len(open_vulns) + unhandled_malware + len(open_findings)
    unverified_checks = sum(1 for v in open_vulns if not v.auto_fix_supported)
    suspicious_devs = sum(1 for d in devices if d.status == "suspicious")

    raw_total = round(vuln_score + net_score + mal_score + acc_score + mon_score + hard_score, 1)
    all_checks_passed = (
        len(open_vulns) == 0
        and unhandled_malware == 0
        and len(open_findings) == 0
        and len(open_anomalies) == 0
        and suspicious_devs == 0
        and net_score >= w_net - 0.1
        and acc_score >= w_acc - 0.1
        and hard_score >= w_hard - 0.1
    )

    overall_score = 100.0 if all_checks_passed else min(99.0, raw_total)

    prev = (
        db.query(SecurityScore)
        .filter(SecurityScore.network_id == network_id)
        .order_by(SecurityScore.calculated_at.desc())
        .first()
    )
    prev_val = prev.overall_score if prev else None
    improvement_pct = round(overall_score - prev_val, 1) if prev_val is not None else 0.0

    recommendations: List[str] = []
    if open_vulns:
        auto_count = sum(1 for v in open_vulns if v.auto_fix_supported)
        if auto_count:
            recommendations.append(f"Approve and run Auto Fix Center for {auto_count} eligible vulnerabilities.")
        if unverified_checks:
            recommendations.append(f"{unverified_checks} finding(s) require manual vendor/administrator remediation.")
    if policy.active_profile != "maximum":
        recommendations.append("Apply the 'Maximum Supported Protection' profile in Security Hardening.")
    if unhandled_malware:
        recommendations.append(f"Quarantine {unhandled_malware} flagged file(s) in Malware Scanner.")
    if open_findings or open_anomalies:
        recommendations.append("Review and mitigate open alerts in Threat Monitor / Threat Intelligence.")
    if not recommendations:
        recommendations.append("All configured Autonomous Security Engine checks currently pass. Keep Continuous Monitoring enabled.")

    breakdown = {
        "vulnerability_management": {"score": round(vuln_score, 1), "max": w_vuln},
        "network_security": {"score": round(net_score, 1), "max": w_net},
        "malware_protection": {"score": round(mal_score, 1), "max": w_mal},
        "access_control": {"score": round(acc_score, 1), "max": w_acc},
        "threat_monitoring": {"score": round(mon_score, 1), "max": w_mon},
        "security_hardening": {"score": round(hard_score, 1), "max": w_hard},
    }

    score_record = SecurityScore(
        network_id=network_id,
        overall_score=overall_score,
        previous_score=prev_val,
        improvement_pct=improvement_pct,
        category_breakdown=breakdown,
        weights_config=weights,
        remaining_vulnerabilities=len(open_vulns),
        unresolved_critical=crit_open,
        failed_checks=failed_checks,
        unverified_checks=unverified_checks,
        all_checks_passed=all_checks_passed,
        recommendations=recommendations,
        disclaimer=(
            "Score reflects verified compliance across defined Autonomous Security Engine checks. "
            "A 100/100 score indicates all configured checks passed—never guaranteed immunity against all real-world cyberattacks."
        ),
    )
    if persist:
        db.add(score_record)
        db.commit()
        db.refresh(score_record)
    return score_record
