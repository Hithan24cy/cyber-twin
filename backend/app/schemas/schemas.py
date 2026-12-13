from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, EmailStr, Field, field_validator

from app.security.auth import validate_virtual_ip


# ---- Auth & Settings ----
class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=6, max_length=128)
    operator_id: Optional[str] = Field(default=None, min_length=4, max_length=40)


class RegisterRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    operator_id: str = Field(min_length=6, max_length=40)
    password: str = Field(min_length=10, max_length=128)


class VerifyEmailRequest(BaseModel):
    email: EmailStr
    code: str = Field(min_length=6, max_length=6)


class UserResponse(BaseModel):
    id: int
    email: EmailStr
    full_name: str
    role: str
    operator_id: str = "CT-ADMIN-0001"
    is_email_verified: bool = True
    is_active: bool
    theme_preference: str
    notifications_enabled: bool
    created_at: datetime
    last_login_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class AuthTokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse


class SettingsUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    theme_preference: Optional[Literal["dark-neon", "midnight-slate"]] = None
    notifications_enabled: Optional[bool] = None


# ---- Virtual Network & Devices ----
DeviceType = Literal[
    "router",
    "firewall",
    "switch",
    "server",
    "web_server",
    "database_server",
    "database",
    "desktop_pc",
    "laptop",
    "access_point",
    "client",
    "admin_workstation",
    "gateway",
]
DeviceStatus = Literal["normal", "suspicious", "isolated"]
OriginSource = Literal["simulated", "imported", "discovered"]
ConnectionStatus = Literal["online", "offline", "disconnected"]


class DeviceCreateRequest(BaseModel):
    network_id: Optional[int] = None
    name: str = Field(min_length=2, max_length=120)
    device_type: DeviceType
    ip_address: str
    mac_address: Optional[str] = None
    operating_system: Optional[str] = "Simulated Linux / Network OS"
    origin_source: OriginSource = "simulated"
    connection_status: ConnectionStatus = "online"
    open_ports: List[int] = Field(default_factory=lambda: [80, 443])
    pos_x: float = 250.0
    pos_y: float = 200.0

    @field_validator("ip_address")
    @classmethod
    def check_virtual_ip(cls, v: str) -> str:
        return validate_virtual_ip(v)


class DeviceUpdateRequest(BaseModel):
    name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    device_type: Optional[DeviceType] = None
    ip_address: Optional[str] = None
    mac_address: Optional[str] = None
    operating_system: Optional[str] = None
    connection_status: Optional[ConnectionStatus] = None
    status: Optional[DeviceStatus] = None
    open_ports: Optional[List[int]] = None
    pos_x: Optional[float] = None
    pos_y: Optional[float] = None

    @field_validator("ip_address")
    @classmethod
    def check_virtual_ip(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        return validate_virtual_ip(v)


class DeviceResponse(BaseModel):
    id: int
    device_uid: str
    network_id: int
    name: str
    device_type: str
    ip_address: str
    mac_address: str = "02:00:00:00:00:01"
    operating_system: str = "Simulated OS"
    origin_source: str = "simulated"
    connection_status: str = "online"
    status: str
    risk_score: float
    packet_rate: float
    bandwidth_mbps: float
    cpu_load: float
    open_ports: List[int]
    pos_x: float
    pos_y: float
    is_demo: bool

    model_config = {"from_attributes": True}


class ConnectionCreateRequest(BaseModel):
    network_id: Optional[int] = None
    source_device_id: int
    target_device_id: int
    link_type: str = Field(default="ethernet", max_length=40)
    bandwidth_limit_mbps: float = Field(default=1000.0, ge=10.0, le=100000.0)
    latency_ms: float = Field(default=2.0, ge=0.1, le=500.0)


class ConnectionResponse(BaseModel):
    id: int
    network_id: int
    source_device_id: int
    target_device_id: int
    link_type: str
    bandwidth_limit_mbps: float
    latency_ms: float
    status: str

    model_config = {"from_attributes": True}


class NetworkCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: Optional[str] = Field(default="", max_length=500)
    subnet_cidr: str = Field(default="192.0.2.0/24", max_length=64)
    activate: bool = True


class NetworkSnapshotImportRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: Optional[str] = ""
    subnet_cidr: str = "192.0.2.0/24"
    devices: List[DeviceCreateRequest]
    connections: List[Dict[str, Any]] = Field(default_factory=list)


class NetworkDetailResponse(BaseModel):
    id: int
    name: str
    description: Optional[str]
    subnet_cidr: str
    is_active: bool
    is_demo: bool
    devices: List[DeviceResponse]
    connections: List[ConnectionResponse]
    graph_stats: Dict[str, Any] = Field(default_factory=dict)


# ---- Simulations ----
AttackType = Literal["brute_force", "port_scan", "ddos_traffic", "data_exfiltration"]
IntensityType = Literal["low", "medium", "high", "critical"]


class SimulationStartRequest(BaseModel):
    network_id: Optional[int] = None
    target_device_id: int
    attack_type: AttackType
    intensity: IntensityType = "medium"
    duration_seconds: int = Field(default=12, ge=5, le=60)
    active_defences: List[str] = Field(default_factory=list)


class SimulationResponse(BaseModel):
    id: int
    session_uid: str
    network_id: int
    target_device_id: Optional[int]
    attack_type: str
    attack_name: str
    intensity: str
    duration_seconds: int
    status: str
    progress_pct: float
    active_defences: List[str]
    total_requests: int
    blocked_requests: int
    peak_packet_rate: float
    peak_server_load: float
    avg_risk_score: float
    logs: List[Dict[str, Any]]
    results_summary: Dict[str, Any]
    is_demo: bool
    started_at: Optional[datetime]
    ended_at: Optional[datetime]
    created_at: datetime

    model_config = {"from_attributes": True}


# ---- AI Analysis ----
class AIAnalyzeRequest(BaseModel):
    network_id: Optional[int] = None
    device_id: Optional[int] = None
    simulation_id: Optional[int] = None
    packet_rate: float = Field(ge=0.0, le=500000.0)
    failed_login_count: int = Field(ge=0, le=100000)
    connection_frequency: float = Field(ge=0.0, le=100000.0)
    unusual_port_count: int = Field(ge=0, le=65535)
    data_transfer_mb: float = Field(ge=0.0, le=1000000.0)
    session_frequency: float = Field(ge=0.0, le=100000.0)
    behavior_deviation: float = Field(ge=0.0, le=100.0)
    persist: bool = True


class AnomalyResponse(BaseModel):
    id: int
    threat_uid: str
    network_id: int
    simulation_id: Optional[int]
    device_id: Optional[int]
    device_name: Optional[str] = None
    device_ip: Optional[str] = None
    is_anomalous: bool
    predicted_category: str
    risk_score: float
    severity: str
    anomaly_score: float
    classifier_confidence: float
    feature_snapshot: Dict[str, Any]
    explanation: str
    recommended_action: str
    status: str
    is_demo: bool
    detected_at: datetime


class ThreatStatusUpdateRequest(BaseModel):
    status: Literal["open", "investigated", "mitigated"]


# ---- Defence Validation ----
DefenceType = Literal[
    "rate_limiting",
    "firewall_filtering",
    "account_lockout",
    "device_isolation",
    "connection_restriction",
    "traffic_filtering",
]


class DefenceTestRequest(BaseModel):
    network_id: Optional[int] = None
    baseline_simulation_id: Optional[int] = None
    target_device_id: Optional[int] = None
    attack_type: Optional[AttackType] = None
    intensity: IntensityType = "high"
    defence_type: DefenceType


class DefenceTestResponse(BaseModel):
    id: int
    test_uid: str
    network_id: int
    baseline_simulation_id: Optional[int]
    defended_simulation_id: Optional[int]
    target_device_id: Optional[int]
    defence_type: str
    defence_name: str
    original_traffic_level: float
    defended_traffic_level: float
    blocked_requests: int
    total_requests: int
    remaining_suspicious_activity: float
    original_server_load: float
    defended_server_load: float
    original_risk_score: float
    defended_risk_score: float
    effectiveness_pct: float
    security_improvement_pct: float
    verdict: str
    notes: str
    is_demo: bool
    tested_at: datetime

    model_config = {"from_attributes": True}


# ---- Reports ----
class ReportGenerateRequest(BaseModel):
    network_id: Optional[int] = None
    title: str = Field(default="CYBER TWIN Security Assessment Report", min_length=3, max_length=200)
    report_format: Literal["pdf", "csv"] = "pdf"


class ReportResponse(BaseModel):
    id: int
    report_uid: str
    title: str
    network_id: Optional[int]
    report_format: str
    summary_data: Dict[str, Any]
    created_at: datetime

    model_config = {"from_attributes": True}
