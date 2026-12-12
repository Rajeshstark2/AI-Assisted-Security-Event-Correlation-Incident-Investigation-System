from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.database.session import get_db, get_database_dialect
from app.services.investigation.assistant_service import check_hf_availability

router = APIRouter(prefix="/api/health", tags=["health"])


@router.get("")
def health_check(db: Session = Depends(get_db)):
    db_ok = False
    db_error = None
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception as exc:
        db_error = str(exc)

    ai_info = check_hf_availability(db)

    return {
        "status": "ok" if db_ok else "degraded",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "database": {
            "connected": db_ok,
            "dialect": get_database_dialect(),
            "error": db_error,
        },
        "ai_model": {
            "status": ai_info["status"],
            "configured_model": ai_info["model"],
            "runtime": ai_info["runtime"],
            "available": ai_info["available"],
        },
    }
