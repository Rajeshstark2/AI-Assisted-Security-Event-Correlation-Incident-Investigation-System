from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
from typing import Optional

from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.models.entities import DataSource, DatasetImport, SecurityEvent
from app.parsers.registry import SUPPORTED_SOURCE_TYPES, parse_by_source_type

ALLOWED_PROVENANCE = {"real_import", "synthetic_lab", "demo_scenario"}
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _sanitize_filename(filename: str) -> str:
    base = Path(filename or "upload.log").name
    cleaned = SAFE_FILENAME_RE.sub("_", base).strip("._")
    return cleaned[:180] or "upload.log"


def get_or_create_data_source(
    db: Session,
    *,
    name: str,
    source_type: str,
    provenance: str,
    description: Optional[str] = None,
) -> DataSource:
    existing = db.query(DataSource).filter_by(name=name).first()
    if existing:
        return existing
    ds = DataSource(
        name=name,
        source_type=source_type,
        provenance=provenance,
        description=description or SUPPORTED_SOURCE_TYPES.get(source_type, source_type),
    )
    db.add(ds)
    db.flush()
    return ds


def ingest_content(
    db: Session,
    *,
    raw_bytes: bytes,
    filename: str,
    source_type: str,
    source_name: str,
    dataset_name: str,
    provenance: str = "real_import",
) -> DatasetImport:
    settings = get_settings()
    if source_type not in SUPPORTED_SOURCE_TYPES:
        raise ValueError(f"Unsupported source_type: {source_type}")
    if provenance not in ALLOWED_PROVENANCE:
        raise ValueError(f"Invalid provenance '{provenance}'. Must be one of: {', '.join(sorted(ALLOWED_PROVENANCE))}")
    if len(raw_bytes) > settings.max_upload_bytes:
        raise ValueError(f"File exceeds maximum allowed upload size of {settings.max_upload_bytes} bytes")
    if len(raw_bytes) == 0:
        raise ValueError("Uploaded file is empty")

    try:
        content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        content = raw_bytes.decode("latin-1", errors="replace")

    if source_type == "csv":
        first_line = content.splitlines()[0] if content.splitlines() else ""
        headers = {h.strip().lower() for h in first_line.split(",") if h.strip()}
        has_ts = bool(headers & {"event_timestamp", "timestamp", "time", "@timestamp", "timecreated"})
        if not has_ts and {"flow duration", "total fwd packets", "label"}.issubset(headers):
            raise ValueError(
                "Detected CIC-IDS2017 MachineLearningCVE feature-vector CSV (contains flow features and Label, "
                "without event timestamps or host/IP fields). Upload or select this dataset on the ML Evaluation "
                "page (/ml-evaluation) to train and evaluate Random Forest or Gradient Boosting models."
            )

    file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    imports_dir = settings.resolve_path(settings.data_dir) / "imports"
    imports_dir.mkdir(parents=True, exist_ok=True)
    safe_name = _sanitize_filename(filename)
    stored_path = (imports_dir / f"{file_sha256[:12]}_{safe_name}").resolve()
    if imports_dir.resolve() not in stored_path.parents:
        raise ValueError("Resolved upload path escapes imports directory")
    stored_path.write_bytes(raw_bytes)

    data_source = get_or_create_data_source(
        db,
        name=source_name,
        source_type=source_type,
        provenance=provenance,
    )

    dataset_import = DatasetImport(
        data_source_id=data_source.id,
        filename=safe_name,
        file_path=str(stored_path),
        file_sha256=file_sha256,
        source_type=source_type,
        dataset_name=dataset_name,
        provenance=provenance,
        status="processing",
        started_at=datetime.now(timezone.utc),
    )
    db.add(dataset_import)
    db.flush()

    parse_result = parse_by_source_type(
        source_type,
        content,
        dataset_name=dataset_name,
        provenance=provenance,
    )

    existing_hashes = {
        row[0]
        for row in db.query(SecurityEvent.dedup_hash).all()
    }

    successful = 0
    duplicates = 0
    for rec in parse_result.records:
        if rec["dedup_hash"] in existing_hashes:
            duplicates += 1
            continue
        existing_hashes.add(rec["dedup_hash"])

        ev = SecurityEvent(
            event_id=rec["event_id"],
            import_id=dataset_import.id,
            source_id=data_source.id,
            source_type=rec["source_type"],
            event_timestamp=rec["event_timestamp"],
            hostname=rec["hostname"],
            username=rec["username"],
            source_ip=rec["source_ip"],
            destination_ip=rec["destination_ip"],
            source_port=rec["source_port"],
            destination_port=rec["destination_port"],
            process_name=rec["process_name"],
            process_command=rec["process_command"],
            event_category=rec["event_category"],
            event_action=rec["event_action"],
            event_outcome=rec["event_outcome"],
            severity=rec["severity"],
            raw_event=rec["raw_event"],
            normalized_event=rec["normalized_event"],
            dataset_name=rec["dataset_name"],
            provenance=rec["provenance"],
            parser_status=rec["parser_status"],
            dedup_hash=rec["dedup_hash"],
        )
        db.add(ev)
        successful += 1

    dataset_import.total_records = parse_result.total_records
    dataset_import.successful_records = successful
    dataset_import.rejected_records = len(parse_result.errors)
    dataset_import.duplicate_records = duplicates
    dataset_import.parsing_errors = parse_result.errors[:200]
    dataset_import.status = "completed" if successful > 0 or len(parse_result.errors) == 0 else "completed_with_errors"
    dataset_import.completed_at = datetime.now(timezone.utc)

    db.commit()
    db.refresh(dataset_import)
    return dataset_import
