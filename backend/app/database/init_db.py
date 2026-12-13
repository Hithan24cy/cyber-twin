from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import Base, SessionLocal, engine
from app.models.entities import (
    DefenceTest,
    DetectedAnomaly,
    NetworkConnection,
    NetworkMetric,
    SimulationSession,
    User,
    VirtualDevice,
    VirtualNetwork,
)
from app.security.auth import hash_password


def init_database(seed_demo: bool = True) -> None:
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        ensure_seed_data(db, seed_demo=seed_demo)
    finally:
        db.close()


def ensure_seed_data(db: Session, seed_demo: bool = True) -> None:
    settings = get_settings()

    admin = db.query(User).filter(User.email == settings.DEMO_ADMIN_EMAIL).first()
    if not admin:
        admin = User(
            email=settings.DEMO_ADMIN_EMAIL,
            full_name="Security Operations Admin",
            hashed_password=hash_password(settings.DEMO_ADMIN_PASSWORD),
            role="admin",
            is_active=True,
        )
        db.add(admin)
        db.commit()
        db.refresh(admin)

    from app.security.auth_guard import ensure_auth_security_seed

    ensure_auth_security_seed(db)

    if not seed_demo or not settings.SEED_DEMO_DATA:
        return

    from app.security_engine.posture import ensure_network_security_state

    existing_net = db.query(VirtualNetwork).first()
    if existing_net:
        ensure_network_security_state(db, existing_net.id)
        return

    network = VirtualNetwork(
        name="Enterprise Core Twin (DEMO DATA)",
        description="Isolated RFC 5737 documentation-range virtual network for cybersecurity simulation.",
        subnet_cidr="192.0.2.0/24",
        is_active=True,
        is_demo=True,
        owner_id=admin.id,
    )
    db.add(network)
    db.commit()
    db.refresh(network)

    device_specs = [
        ("Internet Gateway", "gateway", "192.0.2.1", [80, 443], 60, 210),
        ("Perimeter Firewall", "firewall", "192.0.2.2", [443], 340, 210),
        ("Core Switch Router", "router", "192.0.2.10", [22, 161], 620, 210),
        ("Web Application Server", "web_server", "192.0.2.20", [80, 443, 8080], 910, 80),
        ("Primary Database Server", "database_server", "192.0.2.30", [5432, 3306], 910, 340),
        ("SOC Admin Workstation", "admin_workstation", "192.0.2.40", [22, 3389], 620, 390),
        ("Corporate Client PC", "client", "192.0.2.50", [443], 340, 390),
    ]

    devices = []
    for name, dtype, ip, ports, px, py in device_specs:
        dev = VirtualDevice(
            device_uid=f"DEV-{uuid.uuid4().hex[:6].upper()}",
            network_id=network.id,
            name=name,
            device_type=dtype,
            ip_address=ip,
            status="normal",
            risk_score=11.5 if dtype != "web_server" else 18.0,
            packet_rate=48.0 if dtype != "web_server" else 84.0,
            bandwidth_mbps=14.2,
            cpu_load=19.0,
            open_ports=ports,
            pos_x=px,
            pos_y=py,
            is_demo=True,
        )
        db.add(dev)
        devices.append(dev)
    db.commit()
    for d in devices:
        db.refresh(d)

    # Topology links: Gateway -> Firewall -> Router -> Web / DB / Admin / Client
    links = [
        (devices[0].id, devices[1].id, "wan_uplink", 1000.0, 4.5),
        (devices[1].id, devices[2].id, "trunk", 10000.0, 1.2),
        (devices[2].id, devices[3].id, "dmz_ethernet", 1000.0, 1.5),
        (devices[2].id, devices[4].id, "internal_fiber", 10000.0, 0.8),
        (devices[2].id, devices[5].id, "management_vlan", 1000.0, 1.1),
        (devices[2].id, devices[6].id, "access_lan", 1000.0, 2.0),
        (devices[3].id, devices[4].id, "app_db_link", 1000.0, 1.0),
    ]
    for src, tgt, ltype, bw, lat in links:
        db.add(
            NetworkConnection(
                network_id=network.id,
                source_device_id=src,
                target_device_id=tgt,
                link_type=ltype,
                bandwidth_limit_mbps=bw,
                latency_ms=lat,
                status="active",
            )
        )
    db.commit()

    # Seed baseline telemetry history (DEMO DATA)
    now = datetime.now(timezone.utc)
    for i in range(10):
        ts = now - timedelta(minutes=(10 - i) * 3)
        db.add(
            NetworkMetric(
                network_id=network.id,
                packet_rate=62.0 + (i % 4) * 9.5,
                failed_login_count=1 if i == 4 else 0,
                connection_frequency=15.0 + (i % 3) * 2.5,
                unusual_port_count=0,
                data_transfer_mb=7.8 + (i % 3) * 1.4,
                session_frequency=9.0 + (i % 2) * 2.0,
                behavior_deviation=6.5 + (i % 4) * 1.2,
                server_load_pct=18.5 + (i % 3) * 2.0,
                is_demo=True,
                recorded_at=ts,
            )
        )

    # Seed 1 clearly labelled DEMO simulation + anomaly + defence test
    demo_sim = SimulationSession(
        session_uid="SIM-DEMO-001",
        network_id=network.id,
        target_device_id=devices[3].id,
        attack_type="port_scan",
        attack_name="Port Scanning Simulation (DEMO DATA)",
        intensity="medium",
        duration_seconds=10,
        status="completed",
        progress_pct=100.0,
        active_defences=[],
        total_requests=680,
        blocked_requests=0,
        peak_packet_rate=495.0,
        peak_server_load=44.2,
        avg_risk_score=67.4,
        logs=[
            {
                "tick": 1,
                "timestamp": (now - timedelta(minutes=15)).isoformat(),
                "message": "[DEMO DATA] Port Scanning Simulation -> Web Application Server (192.0.2.20) probed 34 ports.",
                "risk_score": 67.4,
                "severity": "High",
                "blocked": False,
            }
        ],
        results_summary={
            "final_status": "completed",
            "total_requests": 680,
            "blocked_requests": 0,
            "block_rate_pct": 0.0,
            "peak_packet_rate": 495.0,
            "peak_server_load": 44.2,
            "avg_risk_score": 67.4,
            "note": "DEMO DATA baseline sample",
        },
        is_demo=True,
        started_at=now - timedelta(minutes=16),
        ended_at=now - timedelta(minutes=15),
    )
    db.add(demo_sim)
    db.commit()
    db.refresh(demo_sim)

    db.add(
        DetectedAnomaly(
            threat_uid="THR-DEMO-001",
            network_id=network.id,
            simulation_id=demo_sim.id,
            device_id=devices[3].id,
            is_anomalous=True,
            predicted_category="port_scan",
            risk_score=67.4,
            severity="High",
            anomaly_score=0.79,
            classifier_confidence=0.94,
            feature_snapshot={
                "packet_rate": 495.0,
                "failed_login_count": 1,
                "connection_frequency": 162.0,
                "unusual_port_count": 34,
                "data_transfer_mb": 6.4,
                "session_frequency": 42.0,
                "behavior_deviation": 63.0,
            },
            explanation="[DEMO DATA] Detected Port Scanning Pattern driven by unusual port probes (34 ports) and elevated connection frequency (162/min).",
            recommended_action="Apply Firewall Port Filtering and restrict lateral connections.",
            status="investigated",
            is_demo=True,
            detected_at=now - timedelta(minutes=15),
        )
    )

    db.add(
        DefenceTest(
            test_uid="DEF-DEMO-001",
            network_id=network.id,
            baseline_simulation_id=demo_sim.id,
            target_device_id=devices[3].id,
            defence_type="firewall_filtering",
            defence_name="Firewall Filtering (DEMO DATA)",
            original_traffic_level=495.0,
            defended_traffic_level=88.5,
            blocked_requests=598,
            total_requests=680,
            remaining_suspicious_activity=12.1,
            original_server_load=44.2,
            defended_server_load=21.4,
            original_risk_score=67.4,
            defended_risk_score=22.6,
            effectiveness_pct=84.2,
            security_improvement_pct=44.8,
            verdict="Effective Mitigation Verified",
            notes="[DEMO DATA] Firewall Filtering blocked 598/680 port discovery probes in virtual lab.",
            is_demo=True,
            tested_at=now - timedelta(minutes=12),
        )
    )
    db.commit()
