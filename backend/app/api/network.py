import uuid
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.entities import NetworkConnection, User, VirtualDevice, VirtualNetwork
from app.models.security_entities import AdaptiveEvent, DeviceIdentity, DevicePosture
from app.schemas.schemas import (
    ConnectionCreateRequest,
    ConnectionResponse,
    DeviceCreateRequest,
    DeviceResponse,
    DeviceUpdateRequest,
    NetworkCreateRequest,
    NetworkDetailResponse,
    NetworkSnapshotImportRequest,
)
from app.security.auth import get_current_user
from app.security_engine.posture import default_posture_for_device, ensure_network_security_state
from app.services.audit import log_audit_event
from app.simulator.network_twin import compute_graph_stats
from app.simulator.ws_manager import ws_manager

router = APIRouter(prefix="/api/network", tags=["Virtual Network"])


def _generate_sim_mac(device_id: int) -> str:
    return f"02:CT:00:{(device_id >> 8) & 0xFF:02X}:{device_id & 0xFF:02X}:{(device_id * 17) & 0xFF:02X}"


def _ensure_identity(db: Session, dev: VirtualDevice, origin_source: str = "simulated") -> DeviceIdentity:
    ident = db.query(DeviceIdentity).filter(DeviceIdentity.device_id == dev.id).first()
    if not ident:
        os_defaults = {
            "router": "Cisco IOS-XE (Simulated)",
            "firewall": "FortiOS / pfSense (Simulated)",
            "switch": "NX-OS L2/L3 Switch (Simulated)",
            "access_point": "OpenWrt Enterprise AP (Simulated)",
            "server": "Ubuntu Server 22.04 LTS (Simulated)",
            "web_server": "Ubuntu Server 22.04 LTS (Simulated)",
            "database_server": "Debian 12 / PostgreSQL (Simulated)",
            "database": "Debian 12 / PostgreSQL (Simulated)",
            "desktop_pc": "Windows 11 Enterprise (Simulated)",
            "laptop": "Windows 11 / macOS (Simulated)",
            "client": "Windows 11 Enterprise (Simulated)",
            "admin_workstation": "Ubuntu 24.04 SOC Workstation (Simulated)",
            "gateway": "VyOS Edge Gateway (Simulated)",
        }
        ident = DeviceIdentity(
            device_id=dev.id,
            network_id=dev.network_id,
            mac_address=_generate_sim_mac(dev.id),
            operating_system=os_defaults.get(dev.device_type, "Simulated OS"),
            origin_source=origin_source,
            connection_status="online",
        )
        db.add(ident)
        db.commit()
        db.refresh(ident)
    return ident


def _serialize_device(db: Session, dev: VirtualDevice) -> DeviceResponse:
    ident = _ensure_identity(db, dev)
    return DeviceResponse(
        id=dev.id,
        device_uid=dev.device_uid,
        network_id=dev.network_id,
        name=dev.name,
        device_type=dev.device_type,
        ip_address=dev.ip_address,
        mac_address=ident.mac_address,
        operating_system=ident.operating_system,
        origin_source=ident.origin_source,
        connection_status=ident.connection_status,
        status=dev.status,
        risk_score=dev.risk_score,
        packet_rate=dev.packet_rate,
        bandwidth_mbps=dev.bandwidth_mbps,
        cpu_load=dev.cpu_load,
        open_ports=dev.open_ports or [],
        pos_x=dev.pos_x,
        pos_y=dev.pos_y,
        is_demo=dev.is_demo,
    )


def _resolve_network(db: Session, network_id: int | None) -> VirtualNetwork:
    if network_id is not None:
        net = db.query(VirtualNetwork).filter(VirtualNetwork.id == network_id).first()
    else:
        net = db.query(VirtualNetwork).filter(VirtualNetwork.is_active.is_(True)).first()
        if not net:
            net = db.query(VirtualNetwork).first()
    if not net:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No virtual network found.")
    return net


def _serialize_network(db: Session, net: VirtualNetwork) -> NetworkDetailResponse:
    devices = db.query(VirtualDevice).filter(VirtualDevice.network_id == net.id).order_by(VirtualDevice.id).all()
    connections = (
        db.query(NetworkConnection)
        .filter(NetworkConnection.network_id == net.id)
        .order_by(NetworkConnection.id)
        .all()
    )
    return NetworkDetailResponse(
        id=net.id,
        name=net.name,
        description=net.description,
        subnet_cidr=net.subnet_cidr,
        is_active=net.is_active,
        is_demo=net.is_demo,
        devices=[_serialize_device(db, d) for d in devices],
        connections=[ConnectionResponse.model_validate(c) for c in connections],
        graph_stats=compute_graph_stats(devices, connections),
    )


async def _emit_adaptive_event(
    db: Session,
    network_id: int,
    event_type: str,
    severity: str,
    title: str,
    details: str,
) -> None:
    evt = AdaptiveEvent(
        network_id=network_id,
        event_type=event_type,
        severity=severity,
        title=title,
        details=details,
    )
    db.add(evt)
    db.commit()
    db.refresh(evt)
    await ws_manager.broadcast(
        {
            "type": "adaptive_network_event",
            "network_id": network_id,
            "event": {
                "id": evt.id,
                "event_type": evt.event_type,
                "severity": evt.severity,
                "title": evt.title,
                "details": evt.details,
                "created_at": evt.created_at.isoformat(),
            },
        }
    )


@router.get("", response_model=NetworkDetailResponse)
def get_active_network(
    network_id: int | None = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_network(db, network_id)
    return _serialize_network(db, net)


@router.get("/list")
def list_networks(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    nets = db.query(VirtualNetwork).order_by(VirtualNetwork.created_at.desc()).all()
    return [
        {
            "id": n.id,
            "name": n.name,
            "description": n.description,
            "subnet_cidr": n.subnet_cidr,
            "is_active": n.is_active,
            "is_demo": n.is_demo,
            "device_count": len(n.devices),
        }
        for n in nets
    ]


@router.post("", response_model=NetworkDetailResponse, status_code=status.HTTP_201_CREATED)
def create_network(
    payload: NetworkCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if payload.activate:
        db.query(VirtualNetwork).update({VirtualNetwork.is_active: False})

    net = VirtualNetwork(
        name=payload.name.strip(),
        description=payload.description,
        subnet_cidr=payload.subnet_cidr,
        is_active=payload.activate,
        is_demo=False,
        owner_id=current_user.id,
    )
    db.add(net)
    db.commit()
    db.refresh(net)
    ensure_network_security_state(db, net.id)

    log_audit_event(
        db,
        action="network_created",
        resource_type="virtual_network",
        user_id=current_user.id,
        resource_id=str(net.id),
        details=net.name,
    )
    return _serialize_network(db, net)


@router.post("/{network_id}/activate", response_model=NetworkDetailResponse)
def activate_network(
    network_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_network(db, network_id)
    db.query(VirtualNetwork).update({VirtualNetwork.is_active: False})
    net.is_active = True
    db.commit()
    db.refresh(net)
    return _serialize_network(db, net)


@router.post("/import", response_model=NetworkDetailResponse, status_code=status.HTTP_201_CREATED)
async def import_network_snapshot(
    payload: NetworkSnapshotImportRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    db.query(VirtualNetwork).update({VirtualNetwork.is_active: False})
    net = VirtualNetwork(
        name=payload.name.strip(),
        description=payload.description,
        subnet_cidr=payload.subnet_cidr,
        is_active=True,
        is_demo=False,
        owner_id=current_user.id,
    )
    db.add(net)
    db.commit()
    db.refresh(net)

    created_devices: List[VirtualDevice] = []
    for d in payload.devices:
        dev = VirtualDevice(
            device_uid=f"DEV-{uuid.uuid4().hex[:6].upper()}",
            network_id=net.id,
            name=d.name,
            device_type=d.device_type,
            ip_address=d.ip_address,
            status="normal",
            open_ports=d.open_ports,
            pos_x=d.pos_x,
            pos_y=d.pos_y,
            is_demo=False,
        )
        db.add(dev)
        created_devices.append(dev)
    db.commit()
    for idx, dev in enumerate(created_devices):
        db.refresh(dev)
        src_d = payload.devices[idx]
        db.add(
            DeviceIdentity(
                device_id=dev.id,
                network_id=net.id,
                mac_address=src_d.mac_address or _generate_sim_mac(dev.id),
                operating_system=src_d.operating_system or "Imported Device OS",
                origin_source="imported",
                connection_status=src_d.connection_status,
            )
        )
        posture_spec = default_posture_for_device(dev, vulnerable=True)
        db.add(DevicePosture(device_id=dev.id, network_id=net.id, **posture_spec))

    for conn in payload.connections:
        src_idx = conn.get("source_index")
        tgt_idx = conn.get("target_index")
        if isinstance(src_idx, int) and isinstance(tgt_idx, int):
            if 0 <= src_idx < len(created_devices) and 0 <= tgt_idx < len(created_devices) and src_idx != tgt_idx:
                db.add(
                    NetworkConnection(
                        network_id=net.id,
                        source_device_id=created_devices[src_idx].id,
                        target_device_id=created_devices[tgt_idx].id,
                        link_type=conn.get("link_type", "ethernet"),
                    )
                )
    db.commit()
    await _emit_adaptive_event(
        db,
        net.id,
        "new_device_alert",
        "info",
        "Network Imported & Digital Twin Generated",
        f"Imported {len(created_devices)} device(s) into '{net.name}'.",
    )
    log_audit_event(db, action="network_imported", resource_type="virtual_network", user_id=current_user.id, resource_id=str(net.id))
    return _serialize_network(db, net)


@router.post("/devices", response_model=DeviceResponse, status_code=status.HTTP_201_CREATED)
async def add_device(
    payload: DeviceCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    net = _resolve_network(db, payload.network_id)
    existing_ip = (
        db.query(VirtualDevice)
        .filter(VirtualDevice.network_id == net.id, VirtualDevice.ip_address == payload.ip_address)
        .first()
    )
    if existing_ip:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Virtual IP {payload.ip_address} is already assigned in this network.",
        )

    dev = VirtualDevice(
        device_uid=f"DEV-{uuid.uuid4().hex[:6].upper()}",
        network_id=net.id,
        name=payload.name.strip(),
        device_type=payload.device_type,
        ip_address=payload.ip_address,
        status="normal",
        risk_score=10.0,
        packet_rate=35.0,
        bandwidth_mbps=10.0,
        cpu_load=15.0,
        open_ports=payload.open_ports,
        pos_x=payload.pos_x,
        pos_y=payload.pos_y,
        is_demo=False,
    )
    db.add(dev)
    db.commit()
    db.refresh(dev)

    ident = DeviceIdentity(
        device_id=dev.id,
        network_id=net.id,
        mac_address=payload.mac_address or _generate_sim_mac(dev.id),
        operating_system=payload.operating_system or "Simulated OS",
        origin_source=payload.origin_source,
        connection_status=payload.connection_status,
    )
    db.add(ident)
    posture_spec = default_posture_for_device(dev, vulnerable=True)
    db.add(DevicePosture(device_id=dev.id, network_id=net.id, **posture_spec))
    db.commit()

    await _emit_adaptive_event(
        db,
        net.id,
        "new_device_alert",
        "info",
        f"New Device Added: {dev.name}",
        f"{dev.device_type} ({dev.ip_address}, origin={payload.origin_source}) joined '{net.name}'.",
    )
    log_audit_event(
        db,
        action="device_added",
        resource_type="virtual_device",
        user_id=current_user.id,
        resource_id=str(dev.id),
        details=f"{dev.name} ({dev.ip_address})",
    )
    return _serialize_device(db, dev)


@router.put("/devices/{device_id}", response_model=DeviceResponse)
async def update_device(
    device_id: int,
    payload: DeviceUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    dev = db.query(VirtualDevice).filter(VirtualDevice.id == device_id).first()
    if not dev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Virtual device not found.")

    ident = _ensure_identity(db, dev)
    prev_status = dev.status
    prev_conn_status = ident.connection_status

    if payload.name is not None:
        dev.name = payload.name.strip()
    if payload.device_type is not None:
        dev.device_type = payload.device_type
    if payload.ip_address is not None and payload.ip_address != dev.ip_address:
        dup = (
            db.query(VirtualDevice)
            .filter(
                VirtualDevice.network_id == dev.network_id,
                VirtualDevice.ip_address == payload.ip_address,
                VirtualDevice.id != dev.id,
            )
            .first()
        )
        if dup:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="IP address already used on this network.")
        dev.ip_address = payload.ip_address
    if payload.mac_address is not None:
        ident.mac_address = payload.mac_address.strip()
    if payload.operating_system is not None:
        ident.operating_system = payload.operating_system.strip()
    if payload.connection_status is not None:
        ident.connection_status = payload.connection_status
        if payload.connection_status in {"offline", "disconnected"}:
            dev.packet_rate = 0.0
    if payload.status is not None:
        dev.status = payload.status
        if payload.status == "normal":
            dev.risk_score = min(dev.risk_score, 18.0)
    if payload.open_ports is not None:
        dev.open_ports = payload.open_ports
    if payload.pos_x is not None:
        dev.pos_x = payload.pos_x
    if payload.pos_y is not None:
        dev.pos_y = payload.pos_y

    db.commit()
    db.refresh(dev)

    if payload.connection_status and payload.connection_status != prev_conn_status:
        is_down = payload.connection_status in {"offline", "disconnected"}
        await _emit_adaptive_event(
            db,
            dev.network_id,
            "offline_device_alert" if is_down else "device_status_change",
            "warning" if is_down else "info",
            f"Device {payload.connection_status.title()}: {dev.name}",
            f"{dev.name} ({dev.ip_address}) transitioned from {prev_conn_status} to {payload.connection_status}.",
        )
    elif payload.status and payload.status != prev_status:
        await _emit_adaptive_event(
            db,
            dev.network_id,
            "device_status_change",
            "critical" if payload.status == "suspicious" else "info",
            f"Security Status Changed: {dev.name}",
            f"{dev.name} status changed from {prev_status} to {payload.status}.",
        )

    log_audit_event(db, action="device_updated", resource_type="virtual_device", user_id=current_user.id, resource_id=str(dev.id))
    return _serialize_device(db, dev)


@router.delete("/devices/{device_id}", status_code=status.HTTP_200_OK)
async def delete_device(
    device_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    dev = db.query(VirtualDevice).filter(VirtualDevice.id == device_id).first()
    if not dev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Virtual device not found.")

    net_id = dev.network_id
    name = dev.name
    ip = dev.ip_address
    db.query(NetworkConnection).filter(
        (NetworkConnection.source_device_id == device_id) | (NetworkConnection.target_device_id == device_id)
    ).delete(synchronize_session=False)
    db.delete(dev)
    db.commit()
    await _emit_adaptive_event(
        db,
        net_id,
        "offline_device_alert",
        "warning",
        f"Device Removed: {name}",
        f"{name} ({ip}) was removed from the digital twin topology.",
    )
    log_audit_event(db, action="device_deleted", resource_type="virtual_device", user_id=current_user.id, resource_id=str(device_id), details=name)
    return {"deleted": True, "device_id": device_id}


@router.post("/connections", response_model=ConnectionResponse, status_code=status.HTTP_201_CREATED)
async def add_connection(
    payload: ConnectionCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if payload.source_device_id == payload.target_device_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot connect a device to itself.")

    src = db.query(VirtualDevice).filter(VirtualDevice.id == payload.source_device_id).first()
    tgt = db.query(VirtualDevice).filter(VirtualDevice.id == payload.target_device_id).first()
    if not src or not tgt:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Source or target device not found.")
    if src.network_id != tgt.network_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Devices must belong to the same virtual network.")

    existing = (
        db.query(NetworkConnection)
        .filter(
            NetworkConnection.network_id == src.network_id,
            (
                ((NetworkConnection.source_device_id == src.id) & (NetworkConnection.target_device_id == tgt.id))
                | ((NetworkConnection.source_device_id == tgt.id) & (NetworkConnection.target_device_id == src.id))
            ),
        )
        .first()
    )
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Devices are already connected.")

    conn = NetworkConnection(
        network_id=src.network_id,
        source_device_id=src.id,
        target_device_id=tgt.id,
        link_type=payload.link_type,
        bandwidth_limit_mbps=payload.bandwidth_limit_mbps,
        latency_ms=payload.latency_ms,
        status="active",
    )
    db.add(conn)
    db.commit()
    db.refresh(conn)
    if src.status == "suspicious" or tgt.status == "suspicious":
        await _emit_adaptive_event(
            db,
            src.network_id,
            "suspicious_connection",
            "critical",
            f"Suspicious Link Established: {src.name} <-> {tgt.name}",
            f"Connection involves a flagged suspicious device ({src.ip_address} <-> {tgt.ip_address}).",
        )
    log_audit_event(db, action="connection_added", resource_type="network_connection", user_id=current_user.id, resource_id=str(conn.id))
    return ConnectionResponse.model_validate(conn)


@router.delete("/connections/{connection_id}")
def delete_connection(
    connection_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    conn = db.query(NetworkConnection).filter(NetworkConnection.id == connection_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Connection not found.")
    db.delete(conn)
    db.commit()
    return {"deleted": True, "connection_id": connection_id}
