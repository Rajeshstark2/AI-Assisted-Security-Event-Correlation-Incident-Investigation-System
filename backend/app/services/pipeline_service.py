from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.models.entities import (
    Correlation,
    DataSource,
    DatasetImport,
    Detection,
    IOC,
    Incident,
    SecurityEvent,
)
from app.services.correlation.correlation_engine import run_correlation_engine
from app.services.detection.detection_engine import run_detection_engine
from app.services.ingestion.demo_scenario import build_synthetic_lab_events_json
from app.services.ingestion.ingestion_service import ingest_content
from app.services.ioc.ioc_extractor import extract_and_store_iocs


def run_full_analysis_pipeline(db: Session, *, provenance: Optional[str] = None) -> Dict[str, Any]:
    det_res = run_detection_engine(db, provenance=provenance)
    corr_res = run_correlation_engine(db, provenance=provenance)
    ioc_count = extract_and_store_iocs(db, provenance=provenance)
    return {
        "detection": det_res,
        "correlation": corr_res,
        "iocs_extracted": ioc_count,
    }


def load_demonstration_scenario(db: Session) -> Dict[str, Any]:
    payload_bytes = build_synthetic_lab_events_json().encode("utf-8")
    imp = ingest_content(
        db,
        raw_bytes=payload_bytes,
        filename="synthetic_lab_ssh_intrusion_chain.json",
        source_type="synthetic_lab",
        source_name="Controlled Synthetic Lab Scenario",
        dataset_name="lab_ssh_intrusion_chain_v1",
        provenance="synthetic_lab",
    )
    analysis = run_full_analysis_pipeline(db, provenance="synthetic_lab")
    return {
        "import_id": imp.id,
        "dataset_name": imp.dataset_name,
        "provenance": imp.provenance,
        "total_records": imp.total_records,
        "successful_records": imp.successful_records,
        "duplicate_records": imp.duplicate_records,
        "analysis": analysis,
    }


def clear_demonstration_data(db: Session) -> Dict[str, int]:
    demo_provenances = ("synthetic_lab", "demo_scenario")
    deleted_incidents = (
        db.query(Incident).filter(Incident.provenance.in_(demo_provenances)).delete(synchronize_session=False)
    )
    deleted_correlations = (
        db.query(Correlation).filter(Correlation.provenance.in_(demo_provenances)).delete(synchronize_session=False)
    )
    deleted_detections = (
        db.query(Detection).filter(Detection.provenance.in_(demo_provenances)).delete(synchronize_session=False)
    )
    deleted_iocs = (
        db.query(IOC).filter(IOC.provenance.in_(demo_provenances)).delete(synchronize_session=False)
    )
    deleted_events = (
        db.query(SecurityEvent).filter(SecurityEvent.provenance.in_(demo_provenances)).delete(synchronize_session=False)
    )
    deleted_imports = (
        db.query(DatasetImport).filter(DatasetImport.provenance.in_(demo_provenances)).delete(synchronize_session=False)
    )
    deleted_sources = (
        db.query(DataSource).filter(DataSource.provenance.in_(demo_provenances)).delete(synchronize_session=False)
    )
    db.commit()
    return {
        "incidents_deleted": deleted_incidents,
        "correlations_deleted": deleted_correlations,
        "detections_deleted": deleted_detections,
        "iocs_deleted": deleted_iocs,
        "events_deleted": deleted_events,
        "imports_deleted": deleted_imports,
        "sources_deleted": deleted_sources,
    }
