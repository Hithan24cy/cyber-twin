from pathlib import Path
from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db
from app.models.entities import SecurityReport, User
from app.schemas.schemas import ReportGenerateRequest, ReportResponse
from app.security.auth import get_current_user
from app.services.audit import log_audit_event
from app.services.reporting import generate_security_report

router = APIRouter(prefix="/api/reports", tags=["Security Reports"])


@router.get("", response_model=List[ReportResponse])
def list_reports(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    reports = db.query(SecurityReport).order_by(SecurityReport.created_at.desc()).limit(30).all()
    return [ReportResponse.model_validate(r) for r in reports]


@router.post("/generate", response_model=ReportResponse, status_code=status.HTTP_201_CREATED)
def create_report(
    payload: ReportGenerateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    report = generate_security_report(
        db=db,
        title=payload.title.strip(),
        report_format=payload.report_format,
        network_id=payload.network_id,
        user_id=current_user.id,
    )
    log_audit_event(
        db,
        action="report_generated",
        resource_type="security_report",
        user_id=current_user.id,
        resource_id=report.report_uid,
        details=f"{report.title} ({report.report_format})",
    )
    return ReportResponse.model_validate(report)


@router.get("/{report_id}/download")
def download_report(
    report_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    report = db.query(SecurityReport).filter(SecurityReport.id == report_id).first()
    if not report:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    settings = get_settings()
    reports_root = settings.reports_dir.resolve()
    target_file = Path(report.file_path).resolve()

    if reports_root not in target_file.parents or not target_file.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report file missing on server.")

    media_type = "application/pdf" if report.report_format == "pdf" else "text/csv"
    return FileResponse(
        path=str(target_file),
        media_type=media_type,
        filename=target_file.name,
    )
