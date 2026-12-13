from __future__ import annotations

import csv
import io
import json
import platform
import re
import subprocess
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.network import _generate_sim_mac, _serialize_network
from app.database.session import get_db
from app.models.entities import (
    DetectedAnomaly,
    NetworkConnection,
    NetworkMetric,
    User,
    VirtualDevice,
    VirtualNetwork,
)
from app.models.security_entities import (
    AdaptiveEvent,
    DeviceIdentity,
    DevicePosture,
    SecurityAuditLog,
    SecurityFinding,
    SecurityPolicy,
    Vulnerability,
)
from app.security.auth import get_current_user, validate_virtual_ip
from app.security_engine.hardening_and_response import execute_threat_response
from app.security_engine.posture import (
    DEFAULT_RESPONSE_RULES,
    DEFAULT_SCORE_WEIGHTS,
    default_posture_for_device,
    ensure_network_security_state,
)
from app.security_engine.remediation_and_verify import (
    apply_remediations,
    verify_network_security,
)
from app.security_engine.realtime_telemetry import discover_real_local_lan, realtime_telemetry
from app.security_engine.risk_and_score import calculate_security_score
from app.security_engine.vulnerability_scanner import run_vulnerability_scan
from app.simulator.attack_engine import evaluate_defence_comparison
from app.simulator.ws_manager import ws_manager

router = APIRouter(prefix="/api/builder", tags=["Adaptive Network Builder"])


class DiscoverDeviceItem(BaseModel):
    name: str
    device_type: str = "desktop_pc"
    ip_address: str
    mac_address: Optional[str] = None
    operating_system: Optional[str] = "Discovered Network Node"
    open_ports: List[int] = Field(default_factory=lambda: [80, 443])


class DiscoverIngestRequest(BaseModel):
    network_name: str = "Authorized LAN Discovery Twin"
    subnet_cidr: str = "192.168.1.0/24"
    discovery_method: str = "local_arp_agent"
    devices: List[DiscoverDeviceItem] = Field(default_factory=list)
    run_local_arp: bool = False


class AutoProtectRequest(BaseModel):
    network_id: Optional[int] = None
    approved_by_admin: bool = True
    isolate_suspicious_devices: bool = True
    activate_firewall: bool = True


class BuilderVerifyRequest(BaseModel):
    network_id: Optional[int] = None
    attack_type: str = "port_scan"


def _resolve_net(db: Session, network_id: Optional[int]) -> VirtualNetwork:
    net = (
        db.query(VirtualNetwork).filter(VirtualNetwork.id == network_id).first()
        if network_id is not None
        else db.query(VirtualNetwork).filter(VirtualNetwork.is_active.is_(True)).first()
    )
    if not net:
        net = db.query(VirtualNetwork).first()
    if not net:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No virtual network found.")
    ensure_network_security_state(db, net.id)
    return net


@router.post("/demo-network", status_code=status.HTTP_201_CREATED)
async def load_live_demo_network(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    Provisions the preconfigured CYBER TWIN Adaptive Live Demo network:
      Router R1 (192.168.1.1), Firewall FW1 (192.168.1.2),
      PC-01..PC-05 (192.168.1.10-14), Server-01 (192.168.1.100)
    Includes intentional weak configurations and one suspicious traffic scenario on PC-04.
    """
    db.query(VirtualNetwork).update({VirtualNetwork.is_active: False})
    existing_demo = (
        db.query(VirtualNetwork)
        .filter(VirtualNetwork.name == "CYBER TWIN Live Demo Network (192.168.1.0/24)")
        .all()
    )
    for old_net in existing_demo:
        db.delete(old_net)
    db.commit()

    net = VirtualNetwork(
        name="CYBER TWIN Live Demo Network (192.168.1.0/24)",
        description="Preconfigured documentation-only demo topology with weak configs and suspicious traffic on PC-04.",
        subnet_cidr="192.168.1.0/24",
        is_active=True,
        is_demo=True,
        owner_id=current_user.id,
    )
    db.add(net)
    db.commit()
    db.refresh(net)

    specs = [
        # name, type, ip, mac, os, ports, x, y, status, risk, pkt_rate, vulnerable
        ("Router R1", "router", "192.168.1.1", "02:CT:19:21:68:01", "Cisco IOS-XE 17.3 (Sim)", [22, 23, 80], 60, 220, "normal", 58.0, 62.0, True),
        ("Firewall FW1", "firewall", "192.168.1.2", "02:CT:19:21:68:02", "pfSense 2.7 (Sim)", [443], 340, 220, "normal", 18.0, 88.0, False),
        ("PC-01", "desktop_pc", "192.168.1.10", "02:CT:19:21:68:10", "Windows 11 Pro (Sim)", [443], 630, 30, "normal", 12.0, 34.0, False),
        ("PC-02", "desktop_pc", "192.168.1.11", "02:CT:19:21:68:11", "Windows 11 Pro (Sim)", [443], 630, 130, "normal", 14.0, 38.0, False),
        ("PC-03", "desktop_pc", "192.168.1.12", "02:CT:19:21:68:12", "Windows 10 Legacy (Sim)", [22, 23, 3389], 630, 230, "normal", 64.0, 54.0, True),
        ("PC-04", "desktop_pc", "192.168.1.13", "02:CT:19:21:68:13", "Windows 11 Pro (Sim)", [22, 443, 8443], 630, 330, "suspicious", 84.5, 790.0, True),
        ("PC-05", "desktop_pc", "192.168.1.14", "02:CT:19:21:68:14", "Ubuntu Desktop 20.04 (Sim)", [21, 22], 630, 430, "normal", 61.0, 42.0, True),
        ("Server-01", "server", "192.168.1.100", "02:CT:19:21:68:64", "Ubuntu Server 20.04 LTS (Sim)", [22, 23, 80, 443, 8080], 920, 220, "normal", 76.0, 145.0, True),
    ]

    devices: List[VirtualDevice] = []
    for name, dtype, ip, mac, os_name, ports, px, py, st, risk, pkt, vuln in specs:
        dev = VirtualDevice(
            device_uid=f"DEV-{uuid.uuid4().hex[:6].upper()}",
            network_id=net.id,
            name=name,
            device_type=dtype,
            ip_address=ip,
            status=st,
            risk_score=risk,
            packet_rate=pkt,
            bandwidth_mbps=round(pkt * 0.25, 1),
            cpu_load=72.0 if st == "suspicious" else 22.0,
            open_ports=ports,
            pos_x=px,
            pos_y=py,
            is_demo=True,
        )
        db.add(dev)
        devices.append(dev)
    db.commit()

    for idx, dev in enumerate(devices):
        db.refresh(dev)
        _, dtype, _, mac, os_name, _, _, _, _, _, _, is_vuln = specs[idx]
        db.add(
            DeviceIdentity(
                device_id=dev.id,
                network_id=net.id,
                mac_address=mac,
                operating_system=os_name,
                origin_source="simulated",
                connection_status="online",
            )
        )
        posture_spec = default_posture_for_device(dev, vulnerable=is_vuln)
        if dev.name == "Server-01":
            posture_spec["software_packages"] = {"openssh": "8.2p1", "nginx": "1.18.0", "openssl": "1.1.1f"}
            posture_spec["running_services"] = ["ssh", "http", "https", "telnet"]
        db.add(DevicePosture(device_id=dev.id, network_id=net.id, **posture_spec))

    # Topology links: R1 -> FW1 -> PC-01..05 & Server-01, plus PC-04 suspicious probe link to Server-01
    links = [
        (devices[0].id, devices[1].id, "wan_uplink"),
        (devices[1].id, devices[2].id, "access_lan"),
        (devices[1].id, devices[3].id, "access_lan"),
        (devices[1].id, devices[4].id, "access_lan"),
        (devices[1].id, devices[5].id, "access_lan"),
        (devices[1].id, devices[6].id, "access_lan"),
        (devices[1].id, devices[7].id, "server_vlan"),
        (devices[5].id, devices[7].id, "suspicious_probe"),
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

    # Seed suspicious traffic scenario on PC-04
    pc04 = devices[5]
    db.add(
        NetworkMetric(
            network_id=net.id,
            packet_rate=790.0,
            failed_login_count=14,
            connection_frequency=185.0,
            unusual_port_count=26,
            data_transfer_mb=320.0,
            session_frequency=64.0,
            behavior_deviation=78.0,
            server_load_pct=72.0,
            is_demo=True,
        )
    )
    db.add(
        DetectedAnomaly(
            threat_uid=f"THR-{uuid.uuid4().hex[:8].upper()}",
            network_id=net.id,
            device_id=pc04.id,
            is_anomalous=True,
            predicted_category="port_scan",
            risk_score=84.5,
            severity="Critical",
            anomaly_score=0.88,
            classifier_confidence=0.93,
            feature_snapshot={"packet_rate": 790, "unusual_port_count": 26, "data_transfer_mb": 320},
            explanation="[DEMO DATA] PC-04 (192.168.1.13) generated suspicious lateral port probes and high outbound volume toward Server-01.",
            recommended_action="Restrict suspicious PC-04 connection, enable firewall filtering, or isolate PC-04.",
            status="open",
            is_demo=True,
        )
    )
    db.add(
        SecurityFinding(
            event_uid=f"EVT-{uuid.uuid4().hex[:8].upper()}",
            network_id=net.id,
            device_id=pc04.id,
            source_type="live_monitor",
            activity_type="suspicious_connection_frequency",
            severity="Critical",
            risk_score=84.5,
            model_confidence=0.93,
            assessment_score=15.5,
            explanation="[DEMO DATA] PC-04 (192.168.1.13) exhibiting anomalous connection bursts and outbound probe traffic toward Server-01.",
            recommended_response="Isolate PC-04 or block suspicious link to Server-01.",
            status="open",
        )
    )
    db.add(
        AdaptiveEvent(
            network_id=net.id,
            event_type="suspicious_connection",
            severity="critical",
            title="Suspicious Traffic Detected on PC-04 (DEMO DATA)",
            details="PC-04 (192.168.1.13) -> Server-01 (192.168.1.100) anomalous port & data spike.",
        )
    )
    db.commit()

    scan = run_vulnerability_scan(db, net.id, scan_type="full")
    score = calculate_security_score(db, net.id, persist=True)
    await ws_manager.broadcast({"type": "adaptive_network_event", "network_id": net.id})

    return {
        "network": _serialize_network(db, net),
        "initial_scan_uid": scan.scan_uid,
        "vulnerabilities_found": scan.vulnerabilities_found,
        "security_score": score.overall_score,
    }


@router.post("/import-file", status_code=status.HTTP_201_CREATED)
async def import_topology_file(
    file: UploadFile = File(...),
    network_name: Optional[str] = Form(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Imports JSON or CSV topology & configuration files and automatically generates a Digital Twin."""
    raw = await file.read()
    text = raw.decode("utf-8", errors="replace")
    fname = (file.filename or "import.json").lower()

    devices_spec: List[Dict[str, Any]] = []
    connections_spec: List[Dict[str, Any]] = []
    parsed_name = network_name or f"Imported Twin ({file.filename})"
    parsed_subnet = "192.0.2.0/24"

    if fname.endswith(".json"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid JSON topology file.") from exc
        parsed_name = network_name or data.get("name", parsed_name)
        parsed_subnet = data.get("subnet_cidr", parsed_subnet)
        devices_spec = data.get("devices", [])
        connections_spec = data.get("connections", [])
    elif fname.endswith(".csv"):
        reader = csv.DictReader(io.StringIO(text))
        for idx, row in enumerate(reader):
            ip_val = (row.get("ip_address") or row.get("ip") or "").strip()
            if not ip_val:
                continue
            ports_raw = row.get("open_ports") or "80,443"
            ports = [int(p.strip()) for p in re.split(r"[;|,]", ports_raw) if p.strip().isdigit()]
            devices_spec.append({
                "name": (row.get("name") or f"Node-{idx + 1}").strip(),
                "device_type": (row.get("device_type") or row.get("type") or "desktop_pc").strip(),
                "ip_address": ip_val,
                "mac_address": (row.get("mac_address") or row.get("mac") or "").strip() or None,
                "operating_system": (row.get("operating_system") or row.get("os") or "Imported OS").strip(),
                "open_ports": ports or [443],
                "pos_x": 120 + (idx % 4) * 210,
                "pos_y": 100 + (idx // 4) * 150,
            })
        if len(devices_spec) > 1:
            for i in range(1, len(devices_spec)):
                connections_spec.append({"source_index": 0, "target_index": i, "link_type": "imported_link"})
    else:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only .json and .csv topology files are supported.")

    if not devices_spec:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="No valid devices found in uploaded file.")

    db.query(VirtualNetwork).update({VirtualNetwork.is_active: False})
    net = VirtualNetwork(
        name=parsed_name,
        description=f"Automatically generated Digital Twin imported from {file.filename}.",
        subnet_cidr=parsed_subnet,
        is_active=True,
        is_demo=False,
        owner_id=current_user.id,
    )
    db.add(net)
    db.commit()
    db.refresh(net)

    created: List[VirtualDevice] = []
    for idx, item in enumerate(devices_spec):
        try:
            valid_ip = validate_virtual_ip(item["ip_address"])
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

        dev = VirtualDevice(
            device_uid=f"DEV-{uuid.uuid4().hex[:6].upper()}",
            network_id=net.id,
            name=item.get("name", f"Device-{idx+1}"),
            device_type=item.get("device_type", "desktop_pc"),
            ip_address=valid_ip,
            status="normal",
            open_ports=item.get("open_ports", [443]),
            pos_x=float(item.get("pos_x", 120 + (idx % 4) * 210)),
            pos_y=float(item.get("pos_y", 100 + (idx // 4) * 150)),
            is_demo=False,
        )
        db.add(dev)
        created.append(dev)
    db.commit()

    for idx, dev in enumerate(created):
        db.refresh(dev)
        src = devices_spec[idx]
        db.add(
            DeviceIdentity(
                device_id=dev.id,
                network_id=net.id,
                mac_address=src.get("mac_address") or _generate_sim_mac(dev.id),
                operating_system=src.get("operating_system") or "Imported OS",
                origin_source="imported",
                connection_status="online",
            )
        )
        db.add(DevicePosture(device_id=dev.id, network_id=net.id, **default_posture_for_device(dev, vulnerable=True)))

    for conn in connections_spec:
        s_i = conn.get("source_index")
        t_i = conn.get("target_index")
        if isinstance(s_i, int) and isinstance(t_i, int) and 0 <= s_i < len(created) and 0 <= t_i < len(created) and s_i != t_i:
            db.add(
                NetworkConnection(
                    network_id=net.id,
                    source_device_id=created[s_i].id,
                    target_device_id=created[t_i].id,
                    link_type=conn.get("link_type", "ethernet"),
                )
            )

    ensure_network_security_state(db, net.id)
    db.add(
        AdaptiveEvent(
            network_id=net.id,
            event_type="new_device_alert",
            severity="info",
            title=f"Imported Network '{net.name}'",
            details=f"Generated digital twin with {len(created)} imported devices.",
        )
    )
    db.commit()
    return _serialize_network(db, net)


def _read_local_arp_devices() -> List[Dict[str, Any]]:
    """Reads local host ARP table for authorized loopback/private subnet discovery."""
    found: List[Dict[str, Any]] = [
        {
            "name": f"LocalHost ({platform.node() or 'Workstation'})",
            "device_type": "admin_workstation",
            "ip_address": "127.0.0.1" if False else "192.168.1.5",
            "mac_address": "02:LA:00:00:00:05",
            "operating_system": f"{platform.system()} {platform.release()}",
            "open_ports": [8000, 5173],
        }
    ]
    try:
        proc = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=4, check=False)
        for line in proc.stdout.splitlines():
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{17})", line)
            if m:
                ip_str, mac_str = m.group(1), m.group(2).replace("-", ":").upper()
                try:
                    valid = validate_virtual_ip(ip_str)
                except ValueError:
                    continue
                if len(found) >= 10:
                    break
                if not any(d["ip_address"] == valid for d in found):
                    found.append({
                        "name": f"Discovered-{valid.split('.')[-1]}",
                        "device_type": "router" if valid.endswith(".1") else "desktop_pc",
                        "ip_address": valid,
                        "mac_address": mac_str,
                        "operating_system": "ARP Discovered Host",
                        "open_ports": [80, 443],
                    })
    except Exception:
        pass
    return found


@router.post("/discover", status_code=status.HTTP_201_CREATED)
async def ingest_discovered_network(
    payload: DiscoverIngestRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Ingests devices from the authorized local Python discovery agent (SNMP/ARP/Router API/Inventory)."""
    items: List[Dict[str, Any]] = [d.model_dump() for d in payload.devices]
    if payload.run_local_arp or not items:
        items = _read_local_arp_devices()

    db.query(VirtualNetwork).update({VirtualNetwork.is_active: False})
    net = VirtualNetwork(
        name=payload.network_name,
        description=f"Live Discovery Twin via {payload.discovery_method} (Authorized LAN).",
        subnet_cidr=payload.subnet_cidr,
        is_active=True,
        is_demo=False,
        owner_id=current_user.id,
    )
    db.add(net)
    db.commit()
    db.refresh(net)

    created: List[VirtualDevice] = []
    for idx, item in enumerate(items):
        valid_ip = validate_virtual_ip(item["ip_address"])
        dev = VirtualDevice(
            device_uid=f"DEV-{uuid.uuid4().hex[:6].upper()}",
            network_id=net.id,
            name=item["name"],
            device_type=item.get("device_type", "desktop_pc"),
            ip_address=valid_ip,
            status="normal",
            open_ports=item.get("open_ports", [443]),
            pos_x=120 + (idx % 4) * 210,
            pos_y=100 + (idx // 4) * 150,
            is_demo=False,
        )
        db.add(dev)
        created.append(dev)
    db.commit()

    for idx, dev in enumerate(created):
        db.refresh(dev)
        src = items[idx]
        db.add(
            DeviceIdentity(
                device_id=dev.id,
                network_id=net.id,
                mac_address=src.get("mac_address") or _generate_sim_mac(dev.id),
                operating_system=src.get("operating_system") or "Discovered Host",
                origin_source="discovered",
                connection_status="online",
            )
        )
        db.add(DevicePosture(device_id=dev.id, network_id=net.id, **default_posture_for_device(dev, vulnerable=True)))

    if len(created) > 1:
        for i in range(1, len(created)):
            db.add(
                NetworkConnection(
                    network_id=net.id,
                    source_device_id=created[0].id,
                    target_device_id=created[i].id,
                    link_type="discovered_lan",
                )
            )

    ensure_network_security_state(db, net.id)
    db.add(
        AdaptiveEvent(
            network_id=net.id,
            event_type="new_device_alert",
            severity="info",
            title="Authorized Discovery Completed",
            details=f"Discovered {len(created)} asset(s) via {payload.discovery_method}.",
        )
    )
    db.commit()
    await ws_manager.broadcast({"type": "adaptive_network_event", "network_id": net.id})
    return _serialize_network(db, net)


@router.post("/auto-protect")
async def auto_fix_and_protect(
    payload: AutoProtectRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    AUTO FIX & PROTECT:
      - Analyses open vulnerabilities & suspicious devices/connections
      - Requires administrator approval
      - Applies supported vulnerability fixes
      - Restricts suspicious connections, isolates suspicious devices, activates firewall protection
      - Records every action and runs verification
    """
    net = _resolve_net(db, payload.network_id)
    if not payload.approved_by_admin:
        return {
            "approval_required": True,
            "applied": False,
            "message": "Administrator approval is required before modifying virtual devices or isolating suspicious hosts.",
        }

    open_vulns = (
        db.query(Vulnerability)
        .filter(
            Vulnerability.network_id == net.id,
            Vulnerability.auto_fix_supported.is_(True),
            Vulnerability.remediation_status.in_(["open", "failed"]),
        )
        .all()
    )
    vuln_ids = [v.id for v in open_vulns]
    rem_result = None
    if vuln_ids:
        rem_result = apply_remediations(
            db=db,
            network_id=net.id,
            vulnerability_ids=vuln_ids,
            user_id=current_user.id,
            approved_by_admin=True,
            auto_verify=False,
        )

    # Protect suspicious devices & suspicious connections
    protected_actions: List[str] = []
    suspicious_devs = (
        db.query(VirtualDevice)
        .filter(VirtualDevice.network_id == net.id, VirtualDevice.status == "suspicious")
        .all()
    )
    for dev in suspicious_devs:
        if payload.isolate_suspicious_devices:
            execute_threat_response(
                db=db,
                network_id=net.id,
                finding_id=None,
                device_id=dev.id,
                action_type="isolate_device",
                user_id=current_user.id,
                approved_by_admin=True,
                mode="approved_auto",
            )
            protected_actions.append(f"Isolated suspicious device {dev.name} ({dev.ip_address})")

    # Block any explicitly tagged suspicious_probe links
    suspicious_links = (
        db.query(NetworkConnection)
        .filter(NetworkConnection.network_id == net.id, NetworkConnection.link_type == "suspicious_probe")
        .all()
    )
    for lnk in suspicious_links:
        lnk.status = "blocked"
        protected_actions.append(f"Restricted suspicious connection link #{lnk.id}")

    if payload.activate_firewall:
        postures = db.query(DevicePosture).filter(DevicePosture.network_id == net.id).all()
        for p in postures:
            p.firewall_enabled = True
            p.rate_limiting_enabled = True
            if "allow_any_inbound" in (p.firewall_rules or []):
                p.firewall_rules = ["deny_default_inbound", "allow_https_443"]
        protected_actions.append("Activated virtual firewall & rate limiting across network")

    db.query(DetectedAnomaly).filter(
        DetectedAnomaly.network_id == net.id,
        DetectedAnomaly.status == "open",
    ).update({DetectedAnomaly.status: "mitigated"}, synchronize_session=False)
    db.query(SecurityFinding).filter(
        SecurityFinding.network_id == net.id,
        SecurityFinding.status == "open",
    ).update({SecurityFinding.status: "mitigated"}, synchronize_session=False)

    db.add(
        AdaptiveEvent(
            network_id=net.id,
            event_type="security_change",
            severity="info",
            title="Auto Fix & Protect Applied",
            details=f"Applied {len(vuln_ids)} vulnerability fix(es) and {len(protected_actions)} protective control(s).",
        )
    )
    db.add(
        SecurityAuditLog(
            network_id=net.id,
            user_id=current_user.id,
            action="auto_fix_and_protect",
            target_resource=net.name,
            status="success",
            details="; ".join(protected_actions) or "Applied approved fixes",
        )
    )
    db.commit()

    verification = verify_network_security(db, network_id=net.id, user_id=current_user.id)
    await ws_manager.broadcast({"type": "adaptive_network_event", "network_id": net.id})

    return {
        "applied": True,
        "fixes_applied": len(rem_result["actions"]) if rem_result else 0,
        "protective_actions": protected_actions,
        "verification": {
            "verify_uid": verification.verify_uid,
            "before_score": verification.before_score,
            "after_score": verification.after_score,
            "checks_passed": verification.checks_passed,
            "checks_failed": verification.checks_failed,
            "summary": verification.summary,
        },
    }


@router.post("/verify")
def verify_network_security_and_attack(
    payload: BuilderVerifyRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """
    VERIFY NETWORK SECURITY:
      - Re-scans affected devices
      - Verifies protective controls active
      - Checks whether the simulated attack is mitigated under active defences
      - Updates network security score and reports unresolved/unverified findings
    """
    net = _resolve_net(db, payload.network_id)
    verification = verify_network_security(db, network_id=net.id, user_id=current_user.id)
    score = calculate_security_score(db, network_id=net.id, persist=False)

    postures = db.query(DevicePosture).filter(DevicePosture.network_id == net.id).all()
    fw_active = all(p.firewall_enabled for p in postures) if postures else False
    rate_active = all(p.rate_limiting_enabled for p in postures) if postures else False

    active_defences = []
    if fw_active:
        active_defences.append("firewall_filtering")
    if rate_active:
        active_defences.append("rate_limiting")

    attack_check = evaluate_defence_comparison(
        attack_type=payload.attack_type,
        intensity="high",
        defence_type=active_defences[0] if active_defences else "firewall_filtering",
    )

    unresolved = (
        db.query(Vulnerability)
        .filter(
            Vulnerability.network_id == net.id,
            Vulnerability.remediation_status.in_(["open", "manual_required", "failed"]),
        )
        .all()
    )

    return {
        "verify_uid": verification.verify_uid,
        "before_score": verification.before_score,
        "after_score": score.overall_score,
        "checks_passed": verification.checks_passed,
        "checks_failed": verification.checks_failed,
        "protective_controls": {
            "firewall_active_all": fw_active,
            "rate_limiting_active_all": rate_active,
        },
        "attack_mitigation_recheck": {
            "attack_type": payload.attack_type,
            "original_risk": attack_check["original_risk_score"],
            "defended_risk": attack_check["defended_risk_score"],
            "effectiveness_pct": attack_check["effectiveness_pct"],
            "verdict": attack_check["verdict"],
        },
        "unresolved_count": len(unresolved),
        "unverified_count": score.unverified_checks,
        "summary": verification.summary,
    }


@router.get("/adaptive-events")
def list_adaptive_events(
    network_id: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    events = (
        db.query(AdaptiveEvent)
        .filter(AdaptiveEvent.network_id == net.id)
        .order_by(AdaptiveEvent.created_at.desc())
        .limit(30)
        .all()
    )
    return [
        {
            "id": e.id,
            "event_type": e.event_type,
            "severity": e.severity,
            "title": e.title,
            "details": e.details,
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in events
    ]


@router.post("/realtime/discover-host", status_code=status.HTTP_201_CREATED)
async def discover_real_local_host(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Discovers the real local machine, real listening TCP ports, and real private LAN ARP neighbors."""
    net = discover_real_local_lan(db, current_user.id)
    scan = run_vulnerability_scan(db, net.id, scan_type="full")
    score = calculate_security_score(db, net.id, persist=True)
    snap = realtime_telemetry.sample_once(db, net.id)
    await ws_manager.broadcast({"type": "adaptive_network_event", "network_id": net.id})
    return {
        "network": _serialize_network(db, net),
        "scan_uid": scan.scan_uid,
        "security_score": score.overall_score,
        "live_telemetry": snap,
    }


@router.get("/realtime/status")
def get_realtime_status(current_user: User = Depends(get_current_user)):
    return {
        "enabled": realtime_telemetry.enabled,
        "network_id": realtime_telemetry.network_id,
        "latest_snapshot": realtime_telemetry.latest_snapshot,
    }


@router.post("/realtime/start")
async def start_realtime_telemetry(
    network_id: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_net(db, network_id)
    realtime_telemetry.start(net.id)
    snap = realtime_telemetry.sample_once(db, net.id)
    return {"enabled": True, "network_id": net.id, "latest_snapshot": snap}


@router.post("/realtime/stop")
def stop_realtime_telemetry(current_user: User = Depends(get_current_user)):
    realtime_telemetry.stop()
    return {"enabled": False}
