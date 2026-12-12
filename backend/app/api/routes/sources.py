from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from sqlalchemy.orm import Session

from app.database.session import get_db
from app.models.entities import DataSource, DatasetImport, SecurityEvent
from app.parsers.registry import SUPPORTED_SOURCE_TYPES
from app.services.ingestion.ingestion_service import ingest_content
from app.services.pipeline_service import (
    clear_demonstration_data,
    load_demonstration_scenario,
    run_full_analysis_pipeline,
)

router = APIRouter(prefix="/api/sources", tags=["sources"])


@router.get("")
def list_sources(db: Session = Depends(get_db)):
    sources = db.query(DataSource).order_by(DataSource.created_at.desc()).all()
    event_counts = {}
    for row in db.query(SecurityEvent.source_id).all():
        event_counts[row[0]] = event_counts.get(row[0], 0) + 1

    return {
        "supported_source_types": [
            {"source_type": k, "label": v} for k, v in SUPPORTED_SOURCE_TYPES.items()
        ],
        "sources": [
            {
                "id": s.id,
                "name": s.name,
                "source_type": s.source_type,
                "description": s.description,
                "provenance": s.provenance,
                "event_count": event_counts.get(s.id, 0),
                "created_at": s.created_at.isoformat(),
            }
            for s in sources
        ],
    }


@router.get("/imports")
def list_imports(db: Session = Depends(get_db)):
    imports = db.query(DatasetImport).order_by(DatasetImport.started_at.desc()).all()
    return {
        "imports": [
            {
                "id": imp.id,
                "filename": imp.filename,
                "file_sha256": imp.file_sha256,
                "source_type": imp.source_type,
                "dataset_name": imp.dataset_name,
                "provenance": imp.provenance,
                "status": imp.status,
                "total_records": imp.total_records,
                "successful_records": imp.successful_records,
                "rejected_records": imp.rejected_records,
                "duplicate_records": imp.duplicate_records,
                "parsing_errors": imp.parsing_errors,
                "started_at": imp.started_at.isoformat(),
                "completed_at": imp.completed_at.isoformat() if imp.completed_at else None,
            }
            for imp in imports
        ]
    }


@router.post("/upload")
async def upload_security_file(
    file: UploadFile = File(...),
    source_type: str = Form(...),
    source_name: str = Form(...),
    dataset_name: str = Form(...),
    provenance: str = Form("real_import"),
    auto_analyze: bool = Form(True),
    db: Session = Depends(get_db),
):
    raw_bytes = await file.read()
    try:
        imp = ingest_content(
            db,
            raw_bytes=raw_bytes,
            filename=file.filename or "upload.log",
            source_type=source_type.strip(),
            source_name=source_name.strip(),
            dataset_name=dataset_name.strip(),
            provenance=provenance.strip(),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    analysis = None
    if auto_analyze and imp.successful_records > 0:
        analysis = run_full_analysis_pipeline(db)

    return {
        "import": {
            "id": imp.id,
            "filename": imp.filename,
            "file_sha256": imp.file_sha256,
            "source_type": imp.source_type,
            "dataset_name": imp.dataset_name,
            "provenance": imp.provenance,
            "status": imp.status,
            "total_records": imp.total_records,
            "successful_records": imp.successful_records,
            "rejected_records": imp.rejected_records,
            "duplicate_records": imp.duplicate_records,
            "parsing_errors": imp.parsing_errors,
        },
        "analysis": analysis,
    }


@router.post("/demo/load")
def load_demo(db: Session = Depends(get_db)):
    return load_demonstration_scenario(db)


@router.delete("/demo/clear")
def clear_demo(confirm: bool = Query(False), db: Session = Depends(get_db)):
    if not confirm:
        raise HTTPException(
            status_code=400,
            detail="Clearing demonstration data requires confirm=true query parameter.",
        )
    return clear_demonstration_data(db)
