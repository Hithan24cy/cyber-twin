import uuid
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.ai.engine import get_threat_engine
from app.database.session import get_db
from app.models.entities import DetectedAnomaly, User, VirtualDevice, VirtualNetwork
from app.schemas.schemas import AIAnalyzeRequest, AnomalyResponse, ThreatStatusUpdateRequest
from app.security.auth import get_current_user
from app.services.audit import log_audit_event

router = APIRouter(prefix="/api/ai", tags=["AI Threat Engine"])


def _serialize_anomaly(db: Session, a: DetectedAnomaly) -> AnomalyResponse:
    dev = db.query(VirtualDevice).filter(VirtualDevice.id == a.device_id).first() if a.device_id else None
    return AnomalyResponse(
        id=a.id,
        threat_uid=a.threat_uid,
        network_id=a.network_id,
        simulation_id=a.simulation_id,
        device_id=a.device_id,
        device_name=dev.name if dev else None,
        device_ip=dev.ip_address if dev else None,
        is_anomalous=a.is_anomalous,
        predicted_category=a.predicted_category,
        risk_score=a.risk_score,
        severity=a.severity,
        anomaly_score=a.anomaly_score,
        classifier_confidence=a.classifier_confidence,
        feature_snapshot=a.feature_snapshot or {},
        explanation=a.explanation,
        recommended_action=a.recommended_action,
        status=a.status,
        is_demo=a.is_demo,
        detected_at=a.detected_at,
    )


@router.get("/model-info")
def model_info(current_user: User = Depends(get_current_user)):
    return get_threat_engine().get_model_info()


@router.post("/retrain")
def retrain_models(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    metrics = get_threat_engine().retrain()
    log_audit_event(db, action="ml_models_retrained", resource_type="ml_engine", user_id=current_user.id)
    return {"retrained": True, "metrics": metrics}


@router.post("/analyze")
def analyze_telemetry(
    payload: AIAnalyzeRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    engine = get_threat_engine()
    features = {
        "packet_rate": payload.packet_rate,
        "failed_login_count": payload.failed_login_count,
        "connection_frequency": payload.connection_frequency,
        "unusual_port_count": payload.unusual_port_count,
        "data_transfer_mb": payload.data_transfer_mb,
        "session_frequency": payload.session_frequency,
        "behavior_deviation": payload.behavior_deviation,
    }
    result = engine.analyze(features)

    saved_record = None
    if payload.persist:
        net = (
            db.query(VirtualNetwork).filter(VirtualNetwork.id == payload.network_id).first()
            if payload.network_id
            else db.query(VirtualNetwork).filter(VirtualNetwork.is_active.is_(True)).first()
        )
        if not net:
            net = db.query(VirtualNetwork).first()
        if net:
            dev = (
                db.query(VirtualDevice).filter(VirtualDevice.id == payload.device_id).first()
                if payload.device_id
                else None
            )
            anom = DetectedAnomaly(
                threat_uid=f"THR-{uuid.uuid4().hex[:8].upper()}",
                network_id=net.id,
                simulation_id=payload.simulation_id,
                device_id=dev.id if dev else None,
                is_anomalous=result["is_anomalous"],
                predicted_category=result["predicted_category"],
                risk_score=result["risk_score"],
                severity=result["severity"],
                anomaly_score=result["anomaly_score"],
                classifier_confidence=result["classifier_confidence"],
                feature_snapshot=result["feature_snapshot"],
                explanation=result["explanation"],
                recommended_action=result["recommended_action"],
                status="open" if result["is_anomalous"] else "investigated",
                is_demo=False,
            )
            db.add(anom)
            if dev and result["is_anomalous"]:
                dev.risk_score = result["risk_score"]
                if dev.status != "isolated":
                    dev.status = "suspicious" if result["risk_score"] >= 45.0 else "normal"
            db.commit()
            db.refresh(anom)
            saved_record = _serialize_anomaly(db, anom)

    return {"analysis": result, "saved_record": saved_record}


@router.get("/detection-history", response_model=List[AnomalyResponse])
def detection_history(
    network_id: Optional[int] = None,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    search: Optional[str] = None,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    query = db.query(DetectedAnomaly)
    if network_id is not None:
        query = query.filter(DetectedAnomaly.network_id == network_id)
    if severity:
        query = query.filter(DetectedAnomaly.severity == severity)
    if category:
        query = query.filter(DetectedAnomaly.predicted_category == category)

    items = query.order_by(DetectedAnomaly.detected_at.desc()).limit(100).all()
    results = [_serialize_anomaly(db, item) for item in items]

    if search:
        q = search.strip().lower()
        results = [
            r
            for r in results
            if q in r.threat_uid.lower()
            or q in r.predicted_category.lower()
            or (r.device_name and q in r.device_name.lower())
            or q in r.explanation.lower()
        ]
    return results


@router.patch("/threats/{threat_id}", response_model=AnomalyResponse)
def update_threat_status(
    threat_id: int,
    payload: ThreatStatusUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    anom = db.query(DetectedAnomaly).filter(DetectedAnomaly.id == threat_id).first()
    if not anom:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Threat record not found.")

    anom.status = payload.status
    if payload.status == "mitigated" and anom.device_id:
        dev = db.query(VirtualDevice).filter(VirtualDevice.id == anom.device_id).first()
        if dev and dev.status == "suspicious":
            dev.status = "normal"
            dev.risk_score = min(dev.risk_score, 22.0)

    db.commit()
    db.refresh(anom)
    log_audit_event(
        db,
        action="threat_status_updated",
        resource_type="detected_anomaly",
        user_id=current_user.id,
        resource_id=anom.threat_uid,
        details=f"status -> {payload.status}",
    )
    return _serialize_anomaly(db, anom)
