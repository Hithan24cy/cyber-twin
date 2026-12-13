from collections import Counter
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db
from app.models.entities import (
    AuditLog,
    DefenceTest,
    DetectedAnomaly,
    NetworkConnection,
    NetworkMetric,
    SimulationSession,
    User,
    VirtualDevice,
    VirtualNetwork,
)
from app.security.auth import get_current_user

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/summary")
def get_dashboard_summary(
    network_id: int | None = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    network = (
        db.query(VirtualNetwork).filter(VirtualNetwork.id == network_id).first()
        if network_id
        else db.query(VirtualNetwork).filter(VirtualNetwork.is_active.is_(True)).first()
    )
    if not network:
        network = db.query(VirtualNetwork).first()

    net_id = network.id if network else None
    devices = db.query(VirtualDevice).filter(VirtualDevice.network_id == net_id).all() if net_id else []
    connections = db.query(NetworkConnection).filter(NetworkConnection.network_id == net_id).all() if net_id else []
    simulations = db.query(SimulationSession).filter(SimulationSession.network_id == net_id).all() if net_id else []
    anomalies = db.query(DetectedAnomaly).filter(DetectedAnomaly.network_id == net_id).all() if net_id else []
    defences = db.query(DefenceTest).filter(DefenceTest.network_id == net_id).all() if net_id else []

    active_connections = sum(1 for c in connections if c.status == "active")
    completed_sims = sum(1 for s in simulations if s.status in {"completed", "stopped"})
    detected_anomalies = sum(1 for a in anomalies if a.is_anomalous)
    critical_threats = sum(1 for a in anomalies if a.severity == "Critical")
    successful_defences = sum(1 for d in defences if d.effectiveness_pct >= 50.0)

    if devices:
        avg_device_risk = sum(d.risk_score for d in devices) / len(devices)
        peak_device_risk = max(d.risk_score for d in devices)
        network_risk_score = round(0.55 * avg_device_risk + 0.45 * peak_device_risk, 1)
    else:
        network_risk_score = 0.0

    # Charts aggregations
    sim_by_cat = Counter(s.attack_type for s in simulations)
    sev_dist = Counter(a.severity for a in anomalies)

    recent_anomalies = (
        db.query(DetectedAnomaly)
        .filter(DetectedAnomaly.network_id == net_id)
        .order_by(DetectedAnomaly.detected_at.desc())
        .limit(12)
        .all()
        if net_id
        else []
    )

    recent_logs = (
        db.query(AuditLog)
        .order_by(AuditLog.created_at.desc())
        .limit(12)
        .all()
    )

    device_lookup = {d.id: d for d in devices}
    activity_feed = []
    for a in recent_anomalies[:6]:
        dev = device_lookup.get(a.device_id)
        activity_feed.append(
            {
                "id": f"anom-{a.id}",
                "kind": "threat",
                "title": f"{a.predicted_category.replace('_', ' ').title()} ({a.severity})",
                "detail": f"{dev.name if dev else 'Virtual Node'} — Risk {a.risk_score:.1f}/100",
                "is_demo": a.is_demo,
                "timestamp": a.detected_at.isoformat(),
            }
        )
    for d in defences[:4]:
        activity_feed.append(
            {
                "id": f"def-{d.id}",
                "kind": "defence",
                "title": f"{d.defence_name}",
                "detail": f"Effectiveness {d.effectiveness_pct:.1f}% ({d.verdict})",
                "is_demo": d.is_demo,
                "timestamp": d.tested_at.isoformat(),
            }
        )
    activity_feed.sort(key=lambda item: item["timestamp"], reverse=True)

    has_demo_only = bool(simulations) and all(s.is_demo for s in simulations)

    return {
        "network_id": net_id,
        "network_name": network.name if network else "No Active Network",
        "contains_demo_data": any(s.is_demo for s in simulations) or any(d.is_demo for d in devices),
        "demo_only": has_demo_only,
        "kpis": {
            "total_devices": len(devices),
            "active_connections": active_connections,
            "simulations_completed": completed_sims,
            "detected_anomalies": detected_anomalies,
            "critical_threats": critical_threats,
            "network_risk_score": network_risk_score,
            "successful_defence_tests": successful_defences,
        },
        "charts": {
            "simulations_by_category": [
                {"category": k.replace("_", " ").title(), "count": v}
                for k, v in sim_by_cat.items()
            ],
            "severity_distribution": [
                {"severity": sev, "count": sev_dist.get(sev, 0)}
                for sev in ["Low", "Medium", "High", "Critical"]
            ],
            "anomaly_history": [
                {
                    "time": a.detected_at.strftime("%H:%M:%S"),
                    "risk_score": a.risk_score,
                    "anomaly_score": round(a.anomaly_score * 100, 1),
                    "category": a.predicted_category,
                    "is_demo": a.is_demo,
                }
                for a in reversed(recent_anomalies)
            ],
            "defence_comparison": [
                {
                    "name": d.defence_name.replace(" (DEMO DATA)", ""),
                    "before_risk": d.original_risk_score,
                    "after_risk": d.defended_risk_score,
                    "effectiveness": d.effectiveness_pct,
                    "is_demo": d.is_demo,
                }
                for d in defences[:6]
            ],
        },
        "activity_feed": activity_feed[:10],
        "audit_trail": [
            {
                "id": log.id,
                "action": log.action,
                "resource": log.resource_type,
                "details": log.details,
                "timestamp": log.created_at.isoformat(),
            }
            for log in recent_logs
        ],
    }


@router.get("/traffic")
def get_dashboard_traffic(
    network_id: int | None = None,
    limit: int = 30,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    network = (
        db.query(VirtualNetwork).filter(VirtualNetwork.id == network_id).first()
        if network_id
        else db.query(VirtualNetwork).filter(VirtualNetwork.is_active.is_(True)).first()
    )
    if not network:
        return {"points": []}

    metrics = (
        db.query(NetworkMetric)
        .filter(NetworkMetric.network_id == network.id)
        .order_by(NetworkMetric.recorded_at.desc())
        .limit(min(limit, 120))
        .all()
    )
    points = [
        {
            "id": m.id,
            "time": m.recorded_at.strftime("%H:%M:%S"),
            "packet_rate": m.packet_rate,
            "connection_frequency": m.connection_frequency,
            "data_transfer_mb": m.data_transfer_mb,
            "server_load_pct": m.server_load_pct,
            "failed_login_count": m.failed_login_count,
            "is_demo": m.is_demo,
        }
        for m in reversed(metrics)
    ]
    return {"network_id": network.id, "points": points}


@router.get("/system-info")
def get_system_info(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    db_type = "SQLite (Local)" if settings.DATABASE_URL.startswith("sqlite") else "PostgreSQL"
    device_count = db.query(VirtualDevice).count()
    sim_count = db.query(SimulationSession).count()
    return {
        "application": settings.APP_NAME,
        "environment": settings.APP_ENV,
        "database_backend": db_type,
        "database_connected": True,
        "isolation_policy": "Strict RFC 5737 / RFC 1918 Virtual Lab Only (Public IP scanning disabled)",
        "counts": {
            "devices": device_count,
            "simulations": sim_count,
        },
    }
