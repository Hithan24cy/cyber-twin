from __future__ import annotations

import uuid
from typing import Dict, List

from sqlalchemy.orm import Session

from app.models.entities import NetworkConnection, VirtualDevice, VirtualNetwork
from app.models.security_entities import DevicePosture, SecurityPolicy

DEFAULT_SCORE_WEIGHTS: Dict[str, float] = {
    "vulnerability_management": 25.0,
    "network_security": 20.0,
    "malware_protection": 15.0,
    "access_control": 15.0,
    "threat_monitoring": 15.0,
    "security_hardening": 10.0,
}

DEFAULT_RESPONSE_RULES: Dict[str, object] = {
    "auto_block_on_critical": False,
    "auto_rate_limit_on_spike": True,
    "auto_lockout_threshold": 15,
    "auto_quarantine_malicious_uploads": False,
}


def default_posture_for_device(device: VirtualDevice, vulnerable: bool = True) -> dict:
    """Create realistic initial software & configuration posture for a virtual device."""
    dtype = device.device_type
    importance = "critical" if dtype in {"database_server", "firewall", "gateway"} else "high" if dtype in {"web_server", "admin_workstation"} else "medium"
    exposure = "internet_facing" if dtype in {"gateway", "firewall"} else "dmz" if dtype == "web_server" else "internal"

    if vulnerable:
        packages = {"openssh": "8.2p1", "openssl": "1.1.1f"}
        services = ["ssh"]
        if dtype == "web_server":
            packages["nginx"] = "1.18.0"
            services.extend(["http", "https", "telnet"])
        elif dtype == "database_server":
            packages["postgresql"] = "13.2"
            services.extend(["postgresql", "ftp"])
        elif dtype in {"router", "gateway"}:
            services.extend(["http", "telnet"])
        elif dtype == "admin_workstation":
            services.extend(["rdp", "ssh"])

        return {
            "asset_importance": importance,
            "exposure_level": exposure,
            "software_packages": packages,
            "running_services": sorted(set(services)),
            "firewall_enabled": dtype == "firewall",
            "firewall_rules": ["allow_any_inbound"] if dtype != "firewall" else ["allow_any_inbound", "log_basic"],
            "password_policy": {"min_length": 6, "require_complexity": False, "max_attempts": 0, "mfa_enabled": False},
            "permissions_mode": "permissive_wildcard",
            "tls_version": "TLSv1.0",
            "access_restricted": False,
            "logging_enabled": False,
            "segmentation_enabled": False,
            "file_integrity_monitoring": False,
            "rate_limiting_enabled": False,
            "account_lockout_enabled": False,
            "unsupported_legacy_module": False,
        }

    return {
        "asset_importance": importance,
        "exposure_level": exposure,
        "software_packages": {"openssh": "9.6p1", "openssl": "3.0.14"},
        "running_services": ["https"] if dtype == "web_server" else ["ssh"],
        "firewall_enabled": True,
        "firewall_rules": ["deny_default_inbound", "allow_https_443"],
        "password_policy": {"min_length": 14, "require_complexity": True, "max_attempts": 5, "mfa_enabled": True},
        "permissions_mode": "least_privilege",
        "tls_version": "TLSv1.3",
        "access_restricted": True,
        "logging_enabled": True,
        "segmentation_enabled": True,
        "file_integrity_monitoring": True,
        "rate_limiting_enabled": True,
        "account_lockout_enabled": True,
        "unsupported_legacy_module": False,
    }


def ensure_network_security_state(db: Session, network_id: int) -> SecurityPolicy:
    """Guarantees every device in the network has a DevicePosture and the network has a SecurityPolicy."""
    policy = db.query(SecurityPolicy).filter(SecurityPolicy.network_id == network_id).first()
    if not policy:
        policy = SecurityPolicy(
            network_id=network_id,
            active_profile="none",
            previous_snapshot={},
            continuous_monitoring_enabled=False,
            scan_interval_seconds=60,
            auto_response_mode="manual",
            response_rules=dict(DEFAULT_RESPONSE_RULES),
            score_weights=dict(DEFAULT_SCORE_WEIGHTS),
        )
        db.add(policy)
        db.commit()
        db.refresh(policy)

    devices = db.query(VirtualDevice).filter(VirtualDevice.network_id == network_id).all()
    existing_postures = {
        p.device_id: p
        for p in db.query(DevicePosture).filter(DevicePosture.network_id == network_id).all()
    }
    created = False
    for dev in devices:
        if dev.id not in existing_postures:
            spec = default_posture_for_device(dev, vulnerable=True)
            db.add(DevicePosture(device_id=dev.id, network_id=network_id, **spec))
            created = True
    if created:
        db.commit()
    return policy


def create_vulnerable_preset_network(
    db: Session,
    owner_id: int,
    name: str,
    include_unsupported_check: bool = False,
) -> VirtualNetwork:
    """Creates an intentionally vulnerable virtual lab network for Autonomous Security demonstrations."""
    db.query(VirtualNetwork).update({VirtualNetwork.is_active: False})
    net = VirtualNetwork(
        name=name,
        description="Intentionally vulnerable virtual enterprise twin for Autonomous Security Engine validation.",
        subnet_cidr="198.51.100.0/24",
        is_active=True,
        is_demo=False,
        owner_id=owner_id,
    )
    db.add(net)
    db.commit()
    db.refresh(net)

    specs = [
        ("Edge Gateway", "gateway", "198.51.100.1", [22, 23, 80, 443], 80, 200),
        ("Perimeter Firewall", "firewall", "198.51.100.2", [22, 443], 270, 200),
        ("Core Router", "router", "198.51.100.10", [22, 23, 80], 460, 200),
        ("Legacy Web Server", "web_server", "198.51.100.20", [22, 23, 80, 443, 8080], 680, 90),
        ("Customer DB Server", "database_server", "198.51.100.30", [21, 22, 5432], 680, 310),
        ("Admin Jump Host", "admin_workstation", "198.51.100.40", [22, 3389], 460, 360),
    ]

    created_devices: List[VirtualDevice] = []
    for dname, dtype, ip, ports, px, py in specs:
        dev = VirtualDevice(
            device_uid=f"DEV-{uuid.uuid4().hex[:6].upper()}",
            network_id=net.id,
            name=dname,
            device_type=dtype,
            ip_address=ip,
            status="normal",
            risk_score=45.0,
            packet_rate=72.0,
            bandwidth_mbps=18.0,
            cpu_load=28.0,
            open_ports=ports,
            pos_x=px,
            pos_y=py,
            is_demo=False,
        )
        db.add(dev)
        created_devices.append(dev)
    db.commit()
    for d in created_devices:
        db.refresh(d)
        posture_data = default_posture_for_device(d, vulnerable=True)
        if include_unsupported_check and d.device_type == "router":
            posture_data["unsupported_legacy_module"] = True
        db.add(DevicePosture(device_id=d.id, network_id=net.id, **posture_data))

    links = [
        (created_devices[0].id, created_devices[1].id, "wan_uplink"),
        (created_devices[1].id, created_devices[2].id, "trunk"),
        (created_devices[2].id, created_devices[3].id, "dmz_ethernet"),
        (created_devices[2].id, created_devices[4].id, "internal_fiber"),
        (created_devices[2].id, created_devices[5].id, "management_vlan"),
        (created_devices[3].id, created_devices[4].id, "app_db_link"),
    ]
    for s_id, t_id, ltype in links:
        db.add(
            NetworkConnection(
                network_id=net.id,
                source_device_id=s_id,
                target_device_id=t_id,
                link_type=ltype,
                bandwidth_limit_mbps=1000.0,
                latency_ms=1.5,
                status="active",
            )
        )

    db.add(
        SecurityPolicy(
            network_id=net.id,
            active_profile="none",
            previous_snapshot={},
            continuous_monitoring_enabled=False,
            scan_interval_seconds=60,
            auto_response_mode="manual",
            response_rules=dict(DEFAULT_RESPONSE_RULES),
            score_weights=dict(DEFAULT_SCORE_WEIGHTS),
        )
    )
    db.commit()
    return net
