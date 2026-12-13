import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.entities import (
    DefenceTest,
    DetectedAnomaly,
    NetworkConnection,
    SimulationSession,
    User,
    VirtualDevice,
    VirtualNetwork,
)
from app.schemas.schemas import DefenceTestRequest, DefenceTestResponse
from app.security.auth import get_current_user
from app.services.audit import log_audit_event
from app.simulator.attack_engine import DEFENCE_CATALOG, evaluate_defence_comparison

router = APIRouter(prefix="/api/defence", tags=["Defence Validation"])


@router.get("/catalog")
def get_defence_catalog(current_user: User = Depends(get_current_user)):
    return DEFENCE_CATALOG


@router.post("/test", response_model=DefenceTestResponse, status_code=status.HTTP_201_CREATED)
def run_defence_test(
    payload: DefenceTestRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    baseline_sim: Optional[SimulationSession] = None
    if payload.baseline_simulation_id is not None:
        baseline_sim = (
            db.query(SimulationSession)
            .filter(SimulationSession.id == payload.baseline_simulation_id)
            .first()
        )
        if not baseline_sim:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Baseline simulation not found.")

    net_id = payload.network_id or (baseline_sim.network_id if baseline_sim else None)
    if net_id is None:
        active_net = db.query(VirtualNetwork).filter(VirtualNetwork.is_active.is_(True)).first()
        net_id = active_net.id if active_net else None
    if net_id is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No active virtual network found.")

    attack_type = payload.attack_type or (baseline_sim.attack_type if baseline_sim else "ddos_traffic")
    intensity = baseline_sim.intensity if baseline_sim else payload.intensity
    target_device_id = payload.target_device_id or (baseline_sim.target_device_id if baseline_sim else None)

    target_device = (
        db.query(VirtualDevice).filter(VirtualDevice.id == target_device_id).first()
        if target_device_id
        else None
    )

    comparison = evaluate_defence_comparison(
        attack_type=attack_type,
        intensity=intensity,
        defence_type=payload.defence_type,
        baseline_sim=baseline_sim,
        device_isolated=(target_device.status == "isolated" if target_device else False),
    )

    # Apply the virtual defence effect to the target virtual device / links when appropriate
    if target_device:
        if payload.defence_type == "device_isolation":
            target_device.status = "isolated"
            target_device.risk_score = comparison["defended_risk_score"]
            target_device.packet_rate = comparison["defended_traffic_level"]
            target_device.cpu_load = comparison["defended_server_load"]
            db.query(NetworkConnection).filter(
                (NetworkConnection.source_device_id == target_device.id)
                | (NetworkConnection.target_device_id == target_device.id)
            ).update({NetworkConnection.status: "blocked"}, synchronize_session=False)
        elif comparison["effectiveness_pct"] >= 60.0:
            target_device.risk_score = comparison["defended_risk_score"]
            target_device.packet_rate = comparison["defended_traffic_level"]
            target_device.cpu_load = comparison["defended_server_load"]
            if target_device.status == "suspicious" and comparison["defended_risk_score"] < 45.0:
                target_device.status = "normal"

    # Also mark open anomalies for that simulation as mitigated if defense verified effective
    if baseline_sim and comparison["effectiveness_pct"] >= 60.0:
        db.query(DetectedAnomaly).filter(
            DetectedAnomaly.simulation_id == baseline_sim.id,
            DetectedAnomaly.status == "open",
        ).update({DetectedAnomaly.status: "mitigated"}, synchronize_session=False)

    test_record = DefenceTest(
        test_uid=f"DEF-{uuid.uuid4().hex[:8].upper()}",
        network_id=net_id,
        baseline_simulation_id=baseline_sim.id if baseline_sim else None,
        target_device_id=target_device.id if target_device else None,
        defence_type=payload.defence_type,
        defence_name=comparison["defence_name"],
        original_traffic_level=comparison["original_traffic_level"],
        defended_traffic_level=comparison["defended_traffic_level"],
        blocked_requests=comparison["blocked_requests"],
        total_requests=comparison["total_requests"],
        remaining_suspicious_activity=comparison["remaining_suspicious_activity"],
        original_server_load=comparison["original_server_load"],
        defended_server_load=comparison["defended_server_load"],
        original_risk_score=comparison["original_risk_score"],
        defended_risk_score=comparison["defended_risk_score"],
        effectiveness_pct=comparison["effectiveness_pct"],
        security_improvement_pct=comparison["security_improvement_pct"],
        verdict=comparison["verdict"],
        notes=comparison["notes"],
        is_demo=False,
    )
    db.add(test_record)
    db.commit()
    db.refresh(test_record)

    log_audit_event(
        db,
        action="defence_tested",
        resource_type="defence_test",
        user_id=current_user.id,
        resource_id=test_record.test_uid,
        details=f"{test_record.defence_name}: {test_record.verdict} ({test_record.effectiveness_pct}%)",
    )
    return DefenceTestResponse.model_validate(test_record)


@router.get("/results", response_model=List[DefenceTestResponse])
def list_defence_results(
    network_id: Optional[int] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(DefenceTest)
    if network_id is not None:
        query = query.filter(DefenceTest.network_id == network_id)
    results = query.order_by(DefenceTest.tested_at.desc()).limit(30).all()
    return [DefenceTestResponse.model_validate(r) for r in results]


@router.post("/restore-device/{device_id}")
def restore_isolated_device(
    device_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    dev = db.query(VirtualDevice).filter(VirtualDevice.id == device_id).first()
    if not dev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Virtual device not found.")
    dev.status = "normal"
    dev.risk_score = 12.0
    dev.packet_rate = 45.0
    dev.cpu_load = 18.0
    db.query(NetworkConnection).filter(
        (NetworkConnection.source_device_id == dev.id)
        | (NetworkConnection.target_device_id == dev.id)
    ).update({NetworkConnection.status: "active"}, synchronize_session=False)
    db.commit()
    log_audit_event(db, action="device_restored", resource_type="virtual_device", user_id=current_user.id, resource_id=str(dev.id))
    return {"restored": True, "device_id": dev.id, "status": dev.status}
