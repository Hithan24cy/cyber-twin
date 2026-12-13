from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.database.session import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(40), nullable=False, default="admin")
    is_active = Column(Boolean, nullable=False, default=True)
    theme_preference = Column(String(32), nullable=False, default="dark-neon")
    notifications_enabled = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    last_login_at = Column(DateTime(timezone=True), nullable=True)

    networks = relationship("VirtualNetwork", back_populates="owner", cascade="all, delete-orphan")
    audit_logs = relationship("AuditLog", back_populates="user")


class VirtualNetwork(Base):
    __tablename__ = "virtual_networks"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False, index=True)
    description = Column(Text, nullable=True)
    subnet_cidr = Column(String(64), nullable=False, default="192.0.2.0/24")
    is_active = Column(Boolean, nullable=False, default=True, index=True)
    is_demo = Column(Boolean, nullable=False, default=False)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    owner = relationship("User", back_populates="networks")
    devices = relationship("VirtualDevice", back_populates="network", cascade="all, delete-orphan")
    connections = relationship("NetworkConnection", back_populates="network", cascade="all, delete-orphan")
    simulations = relationship("SimulationSession", back_populates="network", cascade="all, delete-orphan")
    metrics = relationship("NetworkMetric", back_populates="network", cascade="all, delete-orphan")


class VirtualDevice(Base):
    __tablename__ = "virtual_devices"

    id = Column(Integer, primary_key=True, index=True)
    device_uid = Column(String(64), unique=True, nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(120), nullable=False)
    device_type = Column(String(50), nullable=False, index=True)  # router, firewall, web_server, database_server, client, admin_workstation, gateway
    ip_address = Column(String(64), nullable=False)
    status = Column(String(32), nullable=False, default="normal", index=True)  # normal, suspicious, isolated
    risk_score = Column(Float, nullable=False, default=8.0)
    packet_rate = Column(Float, nullable=False, default=42.0)
    bandwidth_mbps = Column(Float, nullable=False, default=12.5)
    cpu_load = Column(Float, nullable=False, default=18.0)
    open_ports = Column(JSON, nullable=False, default=list)
    pos_x = Column(Float, nullable=False, default=100.0)
    pos_y = Column(Float, nullable=False, default=100.0)
    is_demo = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    network = relationship("VirtualNetwork", back_populates="devices")
    anomalies = relationship("DetectedAnomaly", back_populates="device")
    attack_events = relationship("AttackEvent", back_populates="target_device")


class NetworkConnection(Base):
    __tablename__ = "network_connections"

    id = Column(Integer, primary_key=True, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), nullable=False, index=True)
    source_device_id = Column(Integer, ForeignKey("virtual_devices.id", ondelete="CASCADE"), nullable=False)
    target_device_id = Column(Integer, ForeignKey("virtual_devices.id", ondelete="CASCADE"), nullable=False)
    link_type = Column(String(40), nullable=False, default="ethernet")
    bandwidth_limit_mbps = Column(Float, nullable=False, default=1000.0)
    latency_ms = Column(Float, nullable=False, default=2.0)
    status = Column(String(32), nullable=False, default="active")  # active, throttled, blocked
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    network = relationship("VirtualNetwork", back_populates="connections")
    source_device = relationship("VirtualDevice", foreign_keys=[source_device_id])
    target_device = relationship("VirtualDevice", foreign_keys=[target_device_id])

    __table_args__ = (
        Index("ix_conn_src_tgt", "network_id", "source_device_id", "target_device_id"),
    )


class SimulationSession(Base):
    __tablename__ = "simulation_sessions"

    id = Column(Integer, primary_key=True, index=True)
    session_uid = Column(String(64), unique=True, nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), nullable=False, index=True)
    target_device_id = Column(Integer, ForeignKey("virtual_devices.id", ondelete="SET NULL"), nullable=True)
    attack_type = Column(String(64), nullable=False, index=True)  # brute_force, port_scan, ddos_traffic, data_exfiltration
    attack_name = Column(String(120), nullable=False)
    intensity = Column(String(32), nullable=False, default="medium")  # low, medium, high, critical
    duration_seconds = Column(Integer, nullable=False, default=15)
    status = Column(String(32), nullable=False, default="pending", index=True)  # pending, running, paused, completed, stopped
    progress_pct = Column(Float, nullable=False, default=0.0)
    active_defences = Column(JSON, nullable=False, default=list)
    total_requests = Column(Integer, nullable=False, default=0)
    blocked_requests = Column(Integer, nullable=False, default=0)
    peak_packet_rate = Column(Float, nullable=False, default=0.0)
    peak_server_load = Column(Float, nullable=False, default=0.0)
    avg_risk_score = Column(Float, nullable=False, default=0.0)
    logs = Column(JSON, nullable=False, default=list)
    results_summary = Column(JSON, nullable=False, default=dict)
    is_demo = Column(Boolean, nullable=False, default=False)
    started_at = Column(DateTime(timezone=True), nullable=True)
    ended_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    network = relationship("VirtualNetwork", back_populates="simulations")
    target_device = relationship("VirtualDevice")
    events = relationship("AttackEvent", back_populates="simulation", cascade="all, delete-orphan")
    anomalies = relationship("DetectedAnomaly", back_populates="simulation")


class AttackEvent(Base):
    __tablename__ = "attack_events"

    id = Column(Integer, primary_key=True, index=True)
    simulation_id = Column(Integer, ForeignKey("simulation_sessions.id", ondelete="CASCADE"), nullable=False, index=True)
    target_device_id = Column(Integer, ForeignKey("virtual_devices.id", ondelete="SET NULL"), nullable=True, index=True)
    event_type = Column(String(64), nullable=False)
    source_virtual_ip = Column(String(64), nullable=False)
    target_port = Column(Integer, nullable=True)
    packet_rate = Column(Float, nullable=False, default=0.0)
    failed_logins = Column(Integer, nullable=False, default=0)
    data_volume_mb = Column(Float, nullable=False, default=0.0)
    blocked = Column(Boolean, nullable=False, default=False)
    message = Column(Text, nullable=False)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    simulation = relationship("SimulationSession", back_populates="events")
    target_device = relationship("VirtualDevice", back_populates="attack_events")


class NetworkMetric(Base):
    __tablename__ = "network_metrics"

    id = Column(Integer, primary_key=True, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), nullable=False, index=True)
    simulation_id = Column(Integer, ForeignKey("simulation_sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    packet_rate = Column(Float, nullable=False, default=0.0)
    failed_login_count = Column(Integer, nullable=False, default=0)
    connection_frequency = Column(Float, nullable=False, default=0.0)
    unusual_port_count = Column(Integer, nullable=False, default=0)
    data_transfer_mb = Column(Float, nullable=False, default=0.0)
    session_frequency = Column(Float, nullable=False, default=0.0)
    behavior_deviation = Column(Float, nullable=False, default=0.0)
    server_load_pct = Column(Float, nullable=False, default=0.0)
    is_demo = Column(Boolean, nullable=False, default=False)
    recorded_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    network = relationship("VirtualNetwork", back_populates="metrics")


class DetectedAnomaly(Base):
    __tablename__ = "detected_anomalies"

    id = Column(Integer, primary_key=True, index=True)
    threat_uid = Column(String(64), unique=True, nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), nullable=False, index=True)
    simulation_id = Column(Integer, ForeignKey("simulation_sessions.id", ondelete="SET NULL"), nullable=True, index=True)
    device_id = Column(Integer, ForeignKey("virtual_devices.id", ondelete="SET NULL"), nullable=True, index=True)
    is_anomalous = Column(Boolean, nullable=False, default=True)
    predicted_category = Column(String(64), nullable=False, index=True)
    risk_score = Column(Float, nullable=False, index=True)
    severity = Column(String(32), nullable=False, index=True)  # Low, Medium, High, Critical
    anomaly_score = Column(Float, nullable=False)
    classifier_confidence = Column(Float, nullable=False)
    feature_snapshot = Column(JSON, nullable=False, default=dict)
    explanation = Column(Text, nullable=False)
    recommended_action = Column(Text, nullable=False)
    status = Column(String(32), nullable=False, default="open", index=True)  # open, investigated, mitigated
    is_demo = Column(Boolean, nullable=False, default=False)
    detected_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    device = relationship("VirtualDevice", back_populates="anomalies")
    simulation = relationship("SimulationSession", back_populates="anomalies")


class DefenceTest(Base):
    __tablename__ = "defence_tests"

    id = Column(Integer, primary_key=True, index=True)
    test_uid = Column(String(64), unique=True, nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="CASCADE"), nullable=False, index=True)
    baseline_simulation_id = Column(Integer, ForeignKey("simulation_sessions.id", ondelete="SET NULL"), nullable=True)
    defended_simulation_id = Column(Integer, ForeignKey("simulation_sessions.id", ondelete="SET NULL"), nullable=True)
    target_device_id = Column(Integer, ForeignKey("virtual_devices.id", ondelete="SET NULL"), nullable=True)
    defence_type = Column(String(64), nullable=False, index=True)  # rate_limiting, firewall_filtering, account_lockout, device_isolation, connection_restriction, traffic_filtering
    defence_name = Column(String(120), nullable=False)
    original_traffic_level = Column(Float, nullable=False)
    defended_traffic_level = Column(Float, nullable=False)
    blocked_requests = Column(Integer, nullable=False)
    total_requests = Column(Integer, nullable=False)
    remaining_suspicious_activity = Column(Float, nullable=False)
    original_server_load = Column(Float, nullable=False)
    defended_server_load = Column(Float, nullable=False)
    original_risk_score = Column(Float, nullable=False)
    defended_risk_score = Column(Float, nullable=False)
    effectiveness_pct = Column(Float, nullable=False)
    security_improvement_pct = Column(Float, nullable=False)
    verdict = Column(String(64), nullable=False)
    notes = Column(Text, nullable=False)
    is_demo = Column(Boolean, nullable=False, default=False)
    tested_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class SecurityReport(Base):
    __tablename__ = "security_reports"

    id = Column(Integer, primary_key=True, index=True)
    report_uid = Column(String(64), unique=True, nullable=False, index=True)
    title = Column(String(200), nullable=False)
    network_id = Column(Integer, ForeignKey("virtual_networks.id", ondelete="SET NULL"), nullable=True)
    created_by_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    report_format = Column(String(16), nullable=False, default="pdf")  # pdf, csv
    file_path = Column(String(500), nullable=False)
    summary_data = Column(JSON, nullable=False, default=dict)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    action = Column(String(120), nullable=False, index=True)
    resource_type = Column(String(64), nullable=False)
    resource_id = Column(String(64), nullable=True)
    details = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    user = relationship("User", back_populates="audit_logs")
