from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


class SecurityScanRequest(BaseModel):
    network_id: Optional[int] = None
    scan_type: Literal["full", "vulnerability", "verification"] = "full"


class VulnerablePresetRequest(BaseModel):
    name: str = Field(default="Vulnerable Enterprise Twin Lab", min_length=3, max_length=120)
    include_unsupported_check: bool = False


class RemediateRequest(BaseModel):
    network_id: Optional[int] = None
    vulnerability_ids: List[int] = Field(min_length=1)
    approved_by_admin: bool = True
    auto_verify: bool = True


class RollbackRemediationRequest(BaseModel):
    remediation_id: int


class HardenRequest(BaseModel):
    network_id: Optional[int] = None
    profile: Literal["basic", "standard", "advanced", "maximum"]
    preview_only: bool = False
    approved_by_admin: bool = True


class VerifySecurityRequest(BaseModel):
    network_id: Optional[int] = None
    remediation_id: Optional[int] = None


class ThreatResponseRequest(BaseModel):
    network_id: Optional[int] = None
    finding_id: Optional[int] = None
    device_id: Optional[int] = None
    action_type: Literal[
        "block_connection",
        "isolate_device",
        "firewall_filtering",
        "restrict_session",
        "rate_limiting",
        "account_lockout",
    ]
    approved_by_admin: bool = True
    mode: Literal["manual", "approved_auto"] = "manual"


class ContinuousPolicyUpdateRequest(BaseModel):
    network_id: Optional[int] = None
    continuous_monitoring_enabled: Optional[bool] = None
    scan_interval_seconds: Optional[int] = Field(default=None, ge=15, le=3600)
    auto_response_mode: Optional[Literal["manual", "approved_auto"]] = None
    response_rules: Optional[Dict[str, Any]] = None
    score_weights: Optional[Dict[str, float]] = None


class LiveMonitorProbeRequest(BaseModel):
    network_id: Optional[int] = None
    device_id: Optional[int] = None
    activity_type: Literal[
        "repeated_failed_logins",
        "abnormal_traffic_spike",
        "suspicious_connection_frequency",
        "unusual_data_transfer",
        "unexpected_service_activity",
        "unauthorized_access_attempt",
    ] = "repeated_failed_logins"
    intensity: Literal["medium", "high", "critical"] = "high"


class AIRiskAssessmentRequest(BaseModel):
    network_id: Optional[int] = None
    device_id: Optional[int] = None
    packet_rate: float = Field(default=65.0, ge=0.0, le=500000.0)
    failed_login_count: int = Field(default=0, ge=0, le=100000)
    connection_frequency: float = Field(default=14.0, ge=0.0, le=100000.0)
    unusual_port_count: int = Field(default=0, ge=0, le=65535)
    data_transfer_mb: float = Field(default=8.0, ge=0.0, le=1000000.0)
    session_frequency: float = Field(default=9.0, ge=0.0, le=100000.0)
    behavior_deviation: float = Field(default=6.0, ge=0.0, le=100.0)
