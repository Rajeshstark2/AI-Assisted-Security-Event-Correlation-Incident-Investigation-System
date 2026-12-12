from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.services.mitre.mitre_service import get_mitre_overview

router = APIRouter(prefix="/api/mitre", tags=["mitre"])


@router.get("")
def list_mitre_techniques(db: Session = Depends(get_db)):
    return get_mitre_overview(db)
