from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class DevicePosture(Base):
    """Stores verifiable configuration, software versions, and security controls for each virtual device."""
    __tablename__ = "device_postures"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("virtual_devices.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), nullable=False, index=True)
    asset_importance = Column(String(24), nullable=False, default="high")  # critical, high, medium, low
    exposure_level = Column(String(24), nullable=False, default="internal")  # internet_facing, dmz, internal
    software_packages = Column(JSON, nullable=False, default=dict)
    running_services = Column(JSON, nullable=False, default=list)
    firewall_enabled = Column(Boolean, nullable=False, default=False)
    firewall_rules = Column(JSON, nullable=False, default=list)
    password_policy = Column(JSON, nullable=False, default=dict)
    permissions_mode = Column(String(40), nullable=False, default="permissive_wildcard")
    tls_version = Column(String(24), nullable=False, default="TLSv1.0")
    access_restricted = Column(Boolean, nullable=False, default=False)
    logging_enabled = Column(Boolean, nullable=False, default=False)
    segmentation_enabled = Column(Boolean, nullable=False, default=False)
    file_integrity_monitoring = Column(Boolean, nullable=False, default=False)
    rate_limiting_enabled = Column(Boolean, nullable=False, default=False)
    account_lockout_enabled = Column(Boolean, nullable=False, default=False)
    unsupported_legacy_module = Column(Boolean, nullable=False, default=False)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class SecurityScan(Base):
    __tablename__ = "security_scans"

    id = Column(Integer, primary_key=True, index=True)
    scan_uid = Column(String(64), unique=True, nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_type = Column(String(40), nullable=False, default="full")  # full, vulnerability, verification, continuous
    status = Column(String(32), nullable=False, default="completed", index=True)  # scanning, completed, failed
    devices_scanned = Column(Integer, nullable=False, default=0)
    vulnerabilities_found = Column(Integer, nullable=False, default=0)
    critical_count = Column(Integer, nullable=False, default=0)
    high_count = Column(Integer, nullable=False, default=0)
    medium_count = Column(Integer, nullable=False, default=0)
    low_count = Column(Integer, nullable=False, default=0)
    summary = Column(JSON, nullable=False, default=dict)
    started_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    completed_at = Column(DateTime(timezone=True), nullable=True)


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    vuln_uid = Column(String(64), unique=True, nullable=False, index=True)
    scan_id = Column(Integer, ForeignKey("security_scans.id", ondelete="CASCADE"), nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), nullable=False, index=True)
    device_id = Column(Integer, ForeignKey("virtual_devices.id", ondelete="CASCADE"), nullable=False, index=True)
    cve_id = Column(String(64), nullable=True, index=True)
    cvss_score = Column(Float, nullable=False, default=5.0)
    standard_ref = Column(String(120), nullable=False)  # CVE / CVSS / OWASP / CIS / NIST
    category = Column(String(64), nullable=False, index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    evidence = Column(Text, nullable=False)
    severity = Column(String(24), nullable=False, index=True)  # Critical, High, Medium, Low
    risk_score = Column(Float, nullable=False)
    possible_impact = Column(Text, nullable=False)
    recommended_fix = Column(Text, nullable=False)
    auto_fix_supported = Column(Boolean, nullable=False, default=True)
    remediation_action_key = Column(String(64), nullable=False)
    remediation_status = Column(String(32), nullable=False, default="open", index=True)  # open, in_progress, resolved, manual_required, failed
    detected_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)

    device = relationship("VirtualDevice")


class MalwareScanResult(Base):
    __tablename__ = "malware_scan_results"

    id = Column(Integer, primary_key=True, index=True)
    scan_uid = Column(String(64), unique=True, nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="SET NULL"), nullable=True)
    file_name = Column(String(255), nullable=False)
    sha256_hash = Column(String(64), nullable=False, index=True)
    file_type = Column(String(120), nullable=False)
    file_size_bytes = Column(Integer, nullable=False)
    scan_status = Column(String(32), nullable=False, index=True)  # clean, malicious, suspicious, quarantined, restored
    detection_reason = Column(Text, nullable=False)
    risk_level = Column(String(24), nullable=False)  # Low, Medium, High, Critical
    recommended_action = Column(Text, nullable=False)
    static_indicators = Column(JSON, nullable=False, default=list)
    quarantined = Column(Boolean, nullable=False, default=False)
    quarantine_path = Column(String(500), nullable=True)
    uploaded_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    scanned_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class SecurityFinding(Base):
    """Live malicious activity monitor & AI risk analysis findings."""
    __tablename__ = "security_findings"

    id = Column(Integer, primary_key=True, index=True)
    event_uid = Column(String(64), unique=True, nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), nullable=False, index=True)
    device_id = Column(Integer, ForeignKey("virtual_devices.id", ondelete="SET NULL"), nullable=True, index=True)
    source_type = Column(String(40), nullable=False, default="live_monitor")  # live_monitor, ai_risk, config_audit
    activity_type = Column(String(80), nullable=False, index=True)
    severity = Column(String(24), nullable=False, index=True)
    risk_score = Column(Float, nullable=False)
    model_confidence = Column(Float, nullable=False, default=0.0)
    assessment_score = Column(Float, nullable=False, default=0.0)
    explanation = Column(Text, nullable=False)
    recommended_response = Column(Text, nullable=False)
    evidence_data = Column(JSON, nullable=False, default=dict)
    status = Column(String(32), nullable=False, default="open", index=True)  # open, mitigated, acknowledged
    detected_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class RemediationAction(Base):
    __tablename__ = "remediation_actions"

    id = Column(Integer, primary_key=True, index=True)
    action_uid = Column(String(64), unique=True, nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), nullable=False, index=True)
    vulnerability_id = Column(Integer, ForeignKey("vulnerabilities.id", ondelete="SET NULL"), nullable=True, index=True)
    device_id = Column(Integer, ForeignKey("virtual_devices.id", ondelete="SET NULL"), nullable=True)
    action_type = Column(String(64), nullable=False)
    title = Column(String(200), nullable=False)
    expected_changes = Column(JSON, nullable=False, default=list)
    backup_snapshot = Column(JSON, nullable=False, default=dict)
    approval_required = Column(Boolean, nullable=False, default=True)
    approved_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    status = Column(String(32), nullable=False, default="pending_approval", index=True)  # pending_approval, applied, verified, rolled_back, failed
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    applied_at = Column(DateTime(timezone=True), nullable=True)


class SecurityScore(Base):
    __tablename__ = "security_scores"

    id = Column(Integer, primary_key=True, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), nullable=False, index=True)
    overall_score = Column(Float, nullable=False)
    previous_score = Column(Float, nullable=True)
    improvement_pct = Column(Float, nullable=False, default=0.0)
    category_breakdown = Column(JSON, nullable=False, default=dict)
    weights_config = Column(JSON, nullable=False, default=dict)
    remaining_vulnerabilities = Column(Integer, nullable=False, default=0)
    unresolved_critical = Column(Integer, nullable=False, default=0)
    failed_checks = Column(Integer, nullable=False, default=0)
    unverified_checks = Column(Integer, nullable=False, default=0)
    all_checks_passed = Column(Boolean, nullable=False, default=False)
    recommendations = Column(JSON, nullable=False, default=list)
    disclaimer = Column(Text, nullable=False)
    calculated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class SecurityPolicy(Base):
    __tablename__ = "security_policies"

    id = Column(Integer, primary_key=True, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    active_profile = Column(String(32), nullable=False, default="none")  # none, basic, standard, advanced, maximum
    previous_snapshot = Column(JSON, nullable=False, default=dict)
    continuous_monitoring_enabled = Column(Boolean, nullable=False, default=False)
    scan_interval_seconds = Column(Integer, nullable=False, default=60)
    auto_response_mode = Column(String(32), nullable=False, default="manual")  # manual, approved_auto
    response_rules = Column(JSON, nullable=False, default=dict)
    score_weights = Column(JSON, nullable=False, default=dict)
    last_continuous_scan_at = Column(DateTime(timezone=True), nullable=True)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class ThreatResponse(Base):
    __tablename__ = "threat_responses"

    id = Column(Integer, primary_key=True, index=True)
    response_uid = Column(String(64), unique=True, nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id = Column(Integer, ForeignKey("security_findings.id", ondelete="SET NULL"), nullable=True)
    device_id = Column(Integer, ForeignKey("virtual_devices.id", ondelete="SET NULL"), nullable=True)
    action_type = Column(String(64), nullable=False)
    mode = Column(String(32), nullable=False, default="manual")  # manual, approved_auto
    status = Column(String(32), nullable=False, default="executed")  # pending_approval, executed, rolled_back, failed
    backup_snapshot = Column(JSON, nullable=False, default=dict)
    notes = Column(Text, nullable=False)
    executed_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    executed_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class VerificationResult(Base):
    __tablename__ = "verification_results"

    id = Column(Integer, primary_key=True, index=True)
    verify_uid = Column(String(64), unique=True, nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_id = Column(Integer, ForeignKey("security_scans.id", ondelete="SET NULL"), nullable=True)
    remediation_id = Column(Integer, ForeignKey("remediation_actions.id", ondelete="SET NULL"), nullable=True)
    before_score = Column(Float, nullable=False)
    after_score = Column(Float, nullable=False)
    checks_total = Column(Integer, nullable=False)
    checks_passed = Column(Integer, nullable=False)
    checks_failed = Column(Integer, nullable=False)
    service_operational = Column(Boolean, nullable=False, default=True)
    summary = Column(Text, nullable=False)
    details = Column(JSON, nullable=False, default=dict)
    verified_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class DeviceIdentity(Base):
    """Stores network identity & adaptive status metadata without altering existing virtual_devices table."""
    __tablename__ = "device_identities"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(Integer, ForeignKey("virtual_devices.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), nullable=False, index=True)
    mac_address = Column(String(32), nullable=False, default="02:00:00:00:00:01")
    operating_system = Column(String(120), nullable=False, default="Simulated Linux")
    origin_source = Column(String(24), nullable=False, default="simulated")  # simulated, imported, discovered
    connection_status = Column(String(24), nullable=False, default="online")  # online, offline, disconnected
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)


class AdaptiveEvent(Base):
    """Tracks adaptive topology, offline/online, traffic, and security state change alerts."""
    __tablename__ = "adaptive_events"

    id = Column(Integer, primary_key=True, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), nullable=False, index=True)
    event_type = Column(String(64), nullable=False, index=True)
    severity = Column(String(24), nullable=False, default="info")
    title = Column(String(200), nullable=False)
    details = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class AuthorizedOperatorId(Base):
    """Allowlist of valid organization Operator IDs permitted to register/login."""
    __tablename__ = "authorized_operator_ids"

    id = Column(Integer, primary_key=True, index=True)
    operator_id = Column(String(40), unique=True, nullable=False, index=True)
    assigned_role = Column(String(40), nullable=False, default="admin")
    is_claimed = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)


class UserSecurityProfile(Base):
    """Stores Operator ID binding, email verification state, and brute-force lockout counters."""
    __tablename__ = "user_security_profiles"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    operator_id = Column(String(40), unique=True, nullable=False, index=True)
    is_email_verified = Column(Boolean, nullable=False, default=False)
    verification_code_hash = Column(String(255), nullable=True)
    verification_expires_at = Column(DateTime(timezone=True), nullable=True)
    failed_login_attempts = Column(Integer, nullable=False, default=0)
    locked_until = Column(DateTime(timezone=True), nullable=True)
    last_failed_at = Column(DateTime(timezone=True), nullable=True)


class SecurityAuditLog(Base):
    __tablename__ = "security_audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="SET NULL"), nullable=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    action = Column(String(120), nullable=False, index=True)
    target_resource = Column(String(120), nullable=False)
    status = Column(String(32), nullable=False, default="success")
    details = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)
