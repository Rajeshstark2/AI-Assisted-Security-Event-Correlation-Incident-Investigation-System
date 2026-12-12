from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.entities import Incident
from app.services.investigation.assistant_service import (
    InferenceConfigError,
    get_engine_status,
    get_latest_investigations_for_incident,
    run_investigation_assistant,
)

router = APIRouter(prefix="/api/assistant", tags=["assistant"])


class InvestigateRequest(BaseModel):
    incident_id: str
    focus_question: Optional[str] = None


@router.get("/status")
def assistant_status(db: Session = Depends(get_db)):
    return get_engine_status(db)


@router.get("/investigations/{incident_id}")
def list_incident_investigations(incident_id: str, db: Session = Depends(get_db)):
    inc = db.query(Incident).filter_by(incident_id=incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    return {
        "incident_id": inc.incident_id,
        "investigations": get_latest_investigations_for_incident(db, inc),
    }


@router.post("/investigate")
def start_local_investigation(body: InvestigateRequest, db: Session = Depends(get_db)):
    inc = db.query(Incident).filter_by(incident_id=body.incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{body.incident_id}' not found")
    try:
        return run_investigation_assistant(
            db,
            inc,
            focus_question=body.focus_question,
        )
    except InferenceConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
