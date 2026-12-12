from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.services.analytics.analytics_service import get_overview_analytics

router = APIRouter(prefix="/api/analytics", tags=["analytics"])


@router.get("/overview")
def overview_analytics(
    source_type: Optional[str] = None,
    category: Optional[str] = None,
    interval: Optional[str] = None,
    start_utc: Optional[str] = None,
    end_utc: Optional[str] = None,
    db: Session = Depends(get_db),
):
    try:
        return get_overview_analytics(
            db,
            source_type=source_type,
            category=category,
            interval=interval,
            start_utc=start_utc,
            end_utc=end_utc,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid filter parameter: {exc}") from exc
