from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db
from app.models.entities import Incident, Report
from app.services.reporting.report_service import generate_incident_report

router = APIRouter(prefix="/api/reports", tags=["reports"])


class GenerateReportRequest(BaseModel):
    incident_id: str
    report_format: str = "json"
    generated_by: str = "analyst"


@router.get("")
def list_reports(db: Session = Depends(get_db)):
    reports = db.query(Report).order_by(Report.created_at.desc()).all()
    inc_map = {i.id: i.incident_id for i in db.query(Incident).all()}
    return {
        "reports": [
            {
                "report_id": r.report_id,
                "incident_id": inc_map.get(r.incident_id),
                "report_format": r.report_format,
                "generated_by": r.generated_by,
                "summary_snapshot": r.summary_snapshot,
                "created_at": r.created_at.isoformat(),
            }
            for r in reports
        ]
    }


@router.post("/generate")
def create_report(body: GenerateReportRequest, db: Session = Depends(get_db)):
    inc = db.query(Incident).filter_by(incident_id=body.incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{body.incident_id}' not found")
    try:
        rep = generate_incident_report(
            db,
            inc,
            report_format=body.report_format,
            generated_by=body.generated_by,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "report_id": rep.report_id,
        "incident_id": inc.incident_id,
        "report_format": rep.report_format,
        "generated_by": rep.generated_by,
        "summary_snapshot": rep.summary_snapshot,
        "created_at": rep.created_at.isoformat(),
    }


@router.get("/{report_id}/download")
def download_report(report_id: str, db: Session = Depends(get_db)):
    rep = db.query(Report).filter_by(report_id=report_id).first()
    if not rep:
        raise HTTPException(status_code=404, detail=f"Report '{report_id}' not found")

    settings = get_settings()
    reports_dir = settings.resolve_path(settings.reports_dir).resolve()
    file_path = Path(rep.file_path).resolve()
    if reports_dir not in file_path.parents or not file_path.exists():
        raise HTTPException(status_code=404, detail="Report file missing or outside reports directory")

    media_type = "application/pdf" if rep.report_format == "pdf" else "application/json"
    return FileResponse(path=str(file_path), media_type=media_type, filename=file_path.name)
