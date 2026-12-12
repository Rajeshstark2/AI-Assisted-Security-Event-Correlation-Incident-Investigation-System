from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.database.session import get_db
from app.models.entities import AppSetting
from app.services.reference_seed import ensure_reference_data

router = APIRouter(prefix="/api/settings", tags=["settings"])


class SettingsUpdateBody(BaseModel):
    brute_force_threshold: int = Field(5, ge=2, le=100)
    brute_force_window_seconds: int = Field(300, ge=30, le=86400)
    prior_failures_threshold: int = Field(3, ge=1, le=50)
    correlation_window_seconds: int = Field(1800, ge=60, le=86400)
    min_score_for_incident: float = Field(0.45, ge=0.1, le=1.0)


def _upsert_setting(db: Session, key: str, value: dict) -> None:
    row = db.query(AppSetting).filter_by(key=key).first()
    if row:
        row.value = value
    else:
        db.add(AppSetting(key=key, value=value))


@router.get("")
def get_all_settings(db: Session = Depends(get_db)):
    ensure_reference_data(db)
    settings = get_settings()
    det = (db.query(AppSetting).filter_by(key="detection").first() or AppSetting(value={})).value
    corr = (db.query(AppSetting).filter_by(key="correlation").first() or AppSetting(value={})).value

    return {
        "detection": {
            "brute_force_threshold": det.get("brute_force_threshold", settings.brute_force_threshold),
            "brute_force_window_seconds": det.get("brute_force_window_seconds", settings.brute_force_window_seconds),
            "prior_failures_threshold": det.get("prior_failures_threshold", 3),
        },
        "correlation": {
            "window_seconds": corr.get("window_seconds", settings.correlation_window_seconds),
            "min_score_for_incident": corr.get("min_score_for_incident", 0.45),
        },
    }


@router.put("")
def update_all_settings(body: SettingsUpdateBody, db: Session = Depends(get_db)):
    _upsert_setting(
        db,
        "detection",
        {
            "brute_force_threshold": body.brute_force_threshold,
            "brute_force_window_seconds": body.brute_force_window_seconds,
            "prior_failures_threshold": body.prior_failures_threshold,
        },
    )
    _upsert_setting(
        db,
        "correlation",
        {
            "window_seconds": body.correlation_window_seconds,
            "min_score_for_incident": body.min_score_for_incident,
        },
    )
    db.commit()
    return get_all_settings(db)
