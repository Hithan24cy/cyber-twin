import uuid
from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.entities import SimulationSession, User, VirtualDevice, VirtualNetwork
from app.schemas.schemas import SimulationResponse, SimulationStartRequest
from app.security.auth import get_current_user
from app.services.audit import log_audit_event
from app.simulator.attack_engine import ATTACK_CATALOG, simulation_runner

router = APIRouter(prefix="/api/simulations", tags=["Attack Simulations"])


@router.get("/catalog")
def get_attack_catalog(current_user: User = Depends(get_current_user)):
    return ATTACK_CATALOG


@router.get("", response_model=List[SimulationResponse])
def list_simulations(
    network_id: int | None = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(SimulationSession)
    if network_id is not None:
        query = query.filter(SimulationSession.network_id == network_id)
    sims = query.order_by(SimulationSession.created_at.desc()).limit(40).all()
    return [SimulationResponse.model_validate(s) for s in sims]


@router.post("/start", response_model=SimulationResponse, status_code=status.HTTP_201_CREATED)
async def start_simulation(
    payload: SimulationStartRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    target_device = db.query(VirtualDevice).filter(VirtualDevice.id == payload.target_device_id).first()
    if not target_device:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Target virtual device not found.")

    net_id = payload.network_id or target_device.network_id
    net = db.query(VirtualNetwork).filter(VirtualNetwork.id == net_id).first()
    if not net:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Virtual network not found.")

    attack_meta = ATTACK_CATALOG[payload.attack_type]
    sim = SimulationSession(
        session_uid=f"SIM-{uuid.uuid4().hex[:8].upper()}",
        network_id=net.id,
        target_device_id=target_device.id,
        attack_type=payload.attack_type,
        attack_name=attack_meta["name"],
        intensity=payload.intensity,
        duration_seconds=payload.duration_seconds,
        status="running",
        progress_pct=0.0,
        active_defences=payload.active_defences,
        logs=[],
        results_summary={},
        is_demo=False,
        started_at=datetime.now(timezone.utc),
    )
    db.add(sim)
    db.commit()
    db.refresh(sim)

    simulation_runner.start(sim.id)
    log_audit_event(
        db,
        action="simulation_started",
        resource_type="simulation_session",
        user_id=current_user.id,
        resource_id=sim.session_uid,
        details=f"{sim.attack_name} targeting {target_device.name} ({target_device.ip_address})",
    )
    return SimulationResponse.model_validate(sim)


@router.post("/{simulation_id}/pause", response_model=SimulationResponse)
def pause_simulation(
    simulation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sim = db.query(SimulationSession).filter(SimulationSession.id == simulation_id).first()
    if not sim:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Simulation not found.")
    simulation_runner.pause(sim.id)
    sim.status = "paused"
    db.commit()
    db.refresh(sim)
    return SimulationResponse.model_validate(sim)


@router.post("/{simulation_id}/resume", response_model=SimulationResponse)
def resume_simulation(
    simulation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sim = db.query(SimulationSession).filter(SimulationSession.id == simulation_id).first()
    if not sim:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Simulation not found.")
    if sim.status in {"completed", "stopped"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot resume a finished simulation.")
    simulation_runner.resume(sim.id)
    sim.status = "running"
    db.commit()
    db.refresh(sim)
    return SimulationResponse.model_validate(sim)


@router.post("/{simulation_id}/stop", response_model=SimulationResponse)
def stop_simulation(
    simulation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sim = db.query(SimulationSession).filter(SimulationSession.id == simulation_id).first()
    if not sim:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Simulation not found.")
    simulation_runner.stop(sim.id)
    if sim.status not in {"completed", "stopped"}:
        sim.status = "stopped"
        sim.ended_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(sim)
    log_audit_event(db, action="simulation_stopped", resource_type="simulation_session", user_id=current_user.id, resource_id=sim.session_uid)
    return SimulationResponse.model_validate(sim)


@router.get("/{simulation_id}/results", response_model=SimulationResponse)
def get_simulation_results(
    simulation_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    sim = db.query(SimulationSession).filter(SimulationSession.id == simulation_id).first()
    if not sim:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Simulation not found.")
    return SimulationResponse.model_validate(sim)
