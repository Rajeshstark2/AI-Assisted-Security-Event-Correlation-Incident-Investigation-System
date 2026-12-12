# IMPORTANT SOURCE CODE

---

## 1. Backend Application Entrypoint, Database Engine & Security Middleware

### `main.py` — `backend/app/main.py`

```python
@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    settings.resolve_path(settings.data_dir).mkdir(parents=True, exist_ok=True)
    settings.resolve_path(settings.reports_dir).mkdir(parents=True, exist_ok=True)
    settings.resolve_path(settings.ml_artifacts_dir).mkdir(parents=True, exist_ok=True)
    db = SessionLocal()
    try:
        ensure_reference_data(db)
    except Exception:
        pass
    finally:
        db.close()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        description="Cybersecurity research system for multi-source event normalization, rule & ML detection, correlation, and evidence-grounded investigation.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list(),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    for r in (
        health_router,
        sources_router,
        events_router,
        detections_router,
        correlations_router,
        incidents_router,
        iocs_router,
        mitre_router,
        ml_router,
        assistant_router,
        reports_router,
        analytics_router,
        settings_router,
    ):
        app.include_router(r)

    return app


app = create_app()
```

### `session.py` — `backend/app/database/session.py`

```python
def _normalize_database_url(raw_url: str) -> str:
    if raw_url.startswith("sqlite:///./"):
        rel = raw_url.removeprefix("sqlite:///./")
        abs_path = (ROOT_DIR / rel).resolve()
        abs_path.parent.mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{abs_path.as_posix()}"
    return raw_url


def build_engine(database_url: str | None = None) -> Engine:
    settings = get_settings()
    url = _normalize_database_url(database_url or settings.database_url)
    connect_args = {}
    if url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
    engine = create_engine(url, pool_pre_ping=True, connect_args=connect_args)

    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _set_sqlite_pragma(dbapi_connection, _connection_record):
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    return engine


engine = build_engine()
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
```

---

## 2. Database ORM Schema (`SQLAlchemy 2.0`)

### `entities.py` — `backend/app/models/entities.py`

```python
class SecurityEvent(Base):
    __tablename__ = "security_events"
    __table_args__ = (
        Index("ix_security_events_ts_cat", "event_timestamp", "event_category"),
        Index("ix_security_events_entities", "hostname", "username", "source_ip"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    import_id: Mapped[int] = mapped_column(ForeignKey("dataset_imports.id", ondelete="CASCADE"), nullable=False, index=True)
    source_id: Mapped[int] = mapped_column(ForeignKey("data_sources.id", ondelete="CASCADE"), nullable=False, index=True)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    event_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    ingestion_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    hostname: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    username: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    source_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    destination_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    source_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    destination_port: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    process_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    process_command: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    event_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    event_action: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    event_outcome: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="info", index=True)

    raw_event: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)
    normalized_event: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)
    dataset_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    provenance: Mapped[str] = mapped_column(String(64), nullable=False, default="real_import", index=True)
    parser_status: Mapped[str] = mapped_column(String(32), nullable=False, default="parsed")
    dedup_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    ml_prediction: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)

    dataset_import: Mapped["DatasetImport"] = relationship(back_populates="events")
    data_source: Mapped["DataSource"] = relationship(back_populates="events")
    incident_links: Mapped[List["IncidentEvent"]] = relationship(back_populates="event", cascade="all, delete-orphan")


class Detection(Base):
    __tablename__ = "detections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    detection_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(ForeignKey("detection_rules.rule_id", ondelete="CASCADE"), nullable=False, index=True)
    detection_name: Mapped[str] = mapped_column(String(255), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.8)
    rule_match_status: Mapped[str] = mapped_column(String(32), nullable=False, default="matched")
    triggered_conditions: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    evidence_event_ids: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    event_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True, index=True)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_steps: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    provenance: Mapped[str] = mapped_column(String(64), nullable=False, default="real_import", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class Correlation(Base):
    __tablename__ = "correlations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    correlation_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    correlation_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence_label: Mapped[str] = mapped_column(String(32), nullable=False)
    window_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    contributing_factors: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    shared_entities: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    event_ids: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    detection_ids: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    provenance: Mapped[str] = mapped_column(String(64), nullable=False, default="real_import", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    relationships: Mapped[List["EventRelationship"]] = relationship(
        back_populates="correlation", cascade="all, delete-orphan"
    )


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    correlation_id: Mapped[Optional[int]] = mapped_column(ForeignKey("correlations.id", ondelete="SET NULL"), nullable=True, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="New", index=True)
    first_observed: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    last_observed: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    affected_users: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    affected_hosts: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    source_ips: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    destination_ips: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    mitre_techniques: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    correlation_explanation: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_actions: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    provenance: Mapped[str] = mapped_column(String(64), nullable=False, default="real_import", index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class ModelVersion(Base):
    __tablename__ = "model_versions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    version_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    algorithm: Mapped[str] = mapped_column(String(128), nullable=False)
    dataset_name: Mapped[str] = mapped_column(String(128), nullable=False)
    dataset_source: Mapped[str] = mapped_column(String(255), nullable=False)
    dataset_version: Mapped[str] = mapped_column(String(64), nullable=False)
    label_definition: Mapped[str] = mapped_column(Text, nullable=False)
    feature_columns: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    hyperparameters: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    artifact_path: Mapped[str] = mapped_column(String(512), nullable=False)
    split_strategy: Mapped[str] = mapped_column(String(255), nullable=False)
    class_distribution: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    evaluations: Mapped[List["ModelEvaluation"]] = relationship(back_populates="model_version", cascade="all, delete-orphan")


class ModelEvaluation(Base):
    __tablename__ = "model_evaluations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    model_version_id: Mapped[int] = mapped_column(ForeignKey("model_versions.id", ondelete="CASCADE"), nullable=False, index=True)
    dataset_name: Mapped[str] = mapped_column(String(128), nullable=False)
    sample_count: Mapped[int] = mapped_column(Integer, nullable=False)
    accuracy: Mapped[float] = mapped_column(Float, nullable=False)
    precision_macro: Mapped[float] = mapped_column(Float, nullable=False)
    recall_macro: Mapped[float] = mapped_column(Float, nullable=False)
    f1_macro: Mapped[float] = mapped_column(Float, nullable=False)
    false_positive_rate: Mapped[float] = mapped_column(Float, nullable=False)
    confusion_matrix: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False)
    per_class_metrics: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False)
    extra_metrics: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    model_version: Mapped["ModelVersion"] = relationship(back_populates="evaluations")
```

---

## 3. Event Ingestion, Security Validation, Parsing & Normalization

### `ingestion_service.py` — `backend/app/services/ingestion/ingestion_service.py`

```python
ALLOWED_PROVENANCE = {"real_import", "synthetic_lab", "demo_scenario"}
SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def _sanitize_filename(filename: str) -> str:
    base = Path(filename or "upload.log").name
    cleaned = SAFE_FILENAME_RE.sub("_", base).strip("._")
    return cleaned[:180] or "upload.log"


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
```

### `linux_auth_parser.py` — `backend/app/parsers/linux_auth_parser.py`

```python
SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<timestamp>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})|(?:\d{4}-\d{2}-\d{2}T\S+))\s+"
    r"(?P<hostname>\S+)\s+(?P<process>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.+)$"
)
FAILED_SSH_RE = re.compile(
    r"Failed\s+(?P<method>\S+)\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
ACCEPTED_SSH_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
SUDO_RE = re.compile(
    r"(?P<user>\S+)\s*:\s*.*?(?:USER=(?P<target_user>\S+)\s*;\s*)?COMMAND=(?P<command>.+)$",
    re.IGNORECASE,
)
```

### `windows_event_parser.py` — `backend/app/parsers/windows_event_parser.py`

```python
WINDOWS_EVENT_ID_MAP = {
    "4624": ("authentication", "windows_logon_success", "success", "info"),
    "4625": ("authentication", "windows_logon_failed", "failure", "medium"),
    "4688": ("process", "process_created", "success", "info"),
    "4672": ("authentication", "special_privileges_assigned", "success", "low"),
    "5156": ("network", "outbound_connection", "success", "info"),
}


def _map_windows_record(record: Dict[str, Any]) -> Dict[str, Any]:
    event_code = str(record.get("EventID") or record.get("event_id_code") or record.get("Id") or "").strip()
    cat, action, outcome, sev = WINDOWS_EVENT_ID_MAP.get(
        event_code,
        (
            str(record.get("event_category") or record.get("Category") or "system").lower(),
            str(record.get("event_action") or record.get("TaskDisplayName") or f"windows_event_{event_code or 'unknown'}").lower(),
            str(record.get("event_outcome") or "unknown").lower(),
            str(record.get("LevelDisplayName") or record.get("severity") or "info").lower(),
        ),
    )
    return {
        "event_timestamp": record.get("TimeCreated") or record.get("event_timestamp") or record.get("timestamp"),
        "hostname": record.get("Computer") or record.get("MachineName") or record.get("hostname"),
        "username": record.get("TargetUserName") or record.get("SubjectUserName") or record.get("username"),
        "source_ip": record.get("IpAddress") or record.get("SourceAddress") or record.get("source_ip"),
        "destination_ip": record.get("DestAddress") or record.get("destination_ip"),
        "source_port": record.get("IpPort") or record.get("SourcePort") or record.get("source_port"),
        "destination_port": record.get("DestPort") or record.get("destination_port"),
        "process_name": record.get("NewProcessName") or record.get("ProcessName") or record.get("process_name"),
        "process_command": record.get("CommandLine") or record.get("process_command"),
        "event_category": cat,
        "event_action": action,
        "event_outcome": outcome,
        "severity": record.get("severity") or sev,
        "windows_event_id": event_code or None,
    }
```

### `normalizer.py` — `backend/app/services/normalization/normalizer.py`

```python
def parse_utc_timestamp(value: Any, default_year: Optional[int] = None) -> datetime:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)):
        dt = datetime.fromtimestamp(value, tz=timezone.utc)
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        dt = date_parser.parse(text)
        # Syslog timestamps like "Dec 10 14:22:01" parse with current year by default
        if default_year is not None and dt.year == datetime.now().year and str(dt.year) not in text:
            dt = dt.replace(year=default_year)
    else:
        raise ValueError("Missing or empty timestamp")

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt


def compute_dedup_hash(normalized: Dict[str, Any]) -> str:
    key_fields = {
        "source_type": normalized.get("source_type"),
        "event_timestamp": normalized.get("event_timestamp").isoformat()
        if isinstance(normalized.get("event_timestamp"), datetime)
        else str(normalized.get("event_timestamp")),
        "hostname": normalized.get("hostname"),
        "username": normalized.get("username"),
        "source_ip": normalized.get("source_ip"),
        "destination_ip": normalized.get("destination_ip"),
        "destination_port": normalized.get("destination_port"),
        "process_name": normalized.get("process_name"),
        "process_command": normalized.get("process_command"),
        "event_category": normalized.get("event_category"),
        "event_action": normalized.get("event_action"),
        "event_outcome": normalized.get("event_outcome"),
        "dataset_name": normalized.get("dataset_name"),
        "provenance": normalized.get("provenance"),
    }
    encoded = json.dumps(key_fields, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
```

---

## 4. Rule-Based Detection Engine & Alert Correlation Engine

### `detection_engine.py` — `backend/app/services/detection/detection_engine.py`

```python
RFC1918_OR_LOCAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
)


def _is_external_ip(ip_str: Optional[str]) -> bool:
    if not ip_str:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        if ip_obj.version == 4:
            if any(ip_obj in net for net in RFC1918_OR_LOCAL_NETS):
                return False
            return not ip_obj.is_multicast
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast)
    except ValueError:
        return False


def run_detection_engine(db: Session, *, provenance: Optional[str] = None) -> Dict[str, Any]:
    ensure_reference_data(db)

    rules = {r.rule_id: r for r in db.query(DetectionRule).filter_by(enabled=True).all()}
    det_settings_row = db.query(AppSetting).filter_by(key="detection").first()
    det_settings = det_settings_row.value if det_settings_row else {}

    query = db.query(SecurityEvent).order_by(SecurityEvent.event_timestamp.asc())
    if provenance:
        query = query.filter(SecurityEvent.provenance == provenance)
    events = query.all()

    created: List[Detection] = []
    if not events:
        return {"events_evaluated": 0, "detections_created": 0, "detections": []}

    # A. Brute-force authentication (RULE-AUTH-001)
    if "RULE-AUTH-001" in rules:
        rule = rules["RULE-AUTH-001"]
        cfg = rule.conditions_config or {}
        threshold = int(det_settings.get("brute_force_threshold", cfg.get("threshold", 5)))
        window_sec = int(det_settings.get("brute_force_window_seconds", cfg.get("window_seconds", 300)))

        auth_failures = [
            ev
            for ev in events
            if ev.event_category == "authentication" and ev.event_outcome == "failure"
        ]
        grouped: Dict[Tuple[str, str, str], List[SecurityEvent]] = defaultdict(list)
        for ev in auth_failures:
            key = (ev.hostname or "unknown-host", ev.username or "unknown-user", ev.source_ip or "unknown-ip")
            grouped[key].append(ev)

        for (host, user, src_ip), group_events in grouped.items():
            group_events.sort(key=lambda e: _ensure_utc(e.event_timestamp))
            left = 0
            window_matches: List[SecurityEvent] = []
            for right in range(len(group_events)):
                while (
                    _ensure_utc(group_events[right].event_timestamp)
                    - _ensure_utc(group_events[left].event_timestamp)
                ) > timedelta(seconds=window_sec):
                    left += 1
                span_events = group_events[left : right + 1]
                if len(span_events) >= threshold:
                    window_matches = span_events

            if window_matches:
                det = _create_detection_if_new(
                    db,
                    rule=rule,
                    evidence_events=window_matches,
                    triggered_conditions=[
                        f"failed_auth_count={len(window_matches)} >= threshold={threshold}",
                        f"window_seconds={window_sec}",
                        f"grouped_by=(host={host}, user={user}, source_ip={src_ip})",
                    ],
                    explanation=(
                        f"Observed {len(window_matches)} failed authentication attempts for account '{user}' "
                        f"on host '{host}' from source IP {src_ip} within {window_sec} seconds."
                    ),
                    confidence=min(0.96, 0.70 + 0.04 * len(window_matches)),
                )
                if det:
                    created.append(det)

    # B. Successful authentication following repeated failures (RULE-AUTH-002)
    if "RULE-AUTH-002" in rules:
        rule = rules["RULE-AUTH-002"]
        cfg = rule.conditions_config or {}
        prior_req = int(det_settings.get("prior_failures_threshold", cfg.get("prior_failures_threshold", 3)))
        window_sec = int(cfg.get("window_seconds", 600))

        by_user_ip: Dict[Tuple[str, str], List[SecurityEvent]] = defaultdict(list)
        for ev in events:
            if ev.event_category == "authentication":
                by_user_ip[(ev.username or "unknown-user", ev.source_ip or "unknown-ip")].append(ev)

        for (user, src_ip), pair_events in by_user_ip.items():
            pair_events.sort(key=lambda e: _ensure_utc(e.event_timestamp))
            for idx, ev in enumerate(pair_events):
                if ev.event_outcome != "success":
                    continue
                ev_ts = _ensure_utc(ev.event_timestamp)
                prior_failures = [
                    prev
                    for prev in pair_events[:idx]
                    if prev.event_outcome == "failure"
                    and (ev_ts - _ensure_utc(prev.event_timestamp)) <= timedelta(seconds=window_sec)
                ]
                if len(prior_failures) >= prior_req:
                    evidence = prior_failures + [ev]
                    det = _create_detection_if_new(
                        db,
                        rule=rule,
                        evidence_events=evidence,
                        triggered_conditions=[
                            f"prior_failures={len(prior_failures)} >= {prior_req}",
                            f"followed_by_success_event={ev.event_id}",
                            f"window_seconds={window_sec}",
                        ],
                        explanation=(
                            f"Account '{user}' authenticated successfully from {src_ip} on host '{ev.hostname or 'unknown'}' "
                            f"after {len(prior_failures)} failed attempts within {window_sec} seconds."
                        ),
                        confidence=0.92,
                    )
                    if det:
                        created.append(det)
```

### `correlation_engine.py` — `backend/app/services/correlation/correlation_engine.py`

```python
def _events_connection_factors(a: SecurityEvent, b: SecurityEvent, window_seconds: int) -> List[Tuple[str, float, str, str]]:
    """
    Return list of (relationship_type, weight, shared_key, reason) between two events within window.
    """
    dt_diff = abs((_utc(a.event_timestamp) - _utc(b.event_timestamp)).total_seconds())
    if dt_diff > window_seconds:
        return []

    factors: List[Tuple[str, float, str, str]] = []
    if a.username and b.username and a.username == b.username:
        factors.append(
            ("shared_username", 0.30, f"user:{a.username}", f"Same account '{a.username}' within {int(dt_diff)}s")
        )
    if a.hostname and b.hostname and a.hostname == b.hostname:
        factors.append(
            ("shared_hostname", 0.25, f"host:{a.hostname}", f"Same host '{a.hostname}' within {int(dt_diff)}s")
        )
    if a.source_ip and b.source_ip and a.source_ip == b.source_ip:
        factors.append(
            ("shared_source_ip", 0.20, f"src_ip:{a.source_ip}", f"Same source IP {a.source_ip} within {int(dt_diff)}s")
        )
    if a.destination_ip and b.destination_ip and a.destination_ip == b.destination_ip:
        factors.append(
            ("shared_destination_ip", 0.15, f"dst_ip:{a.destination_ip}", f"Same destination IP {a.destination_ip} within {int(dt_diff)}s")
        )
    if (
        a.event_category == "authentication"
        and b.event_category in {"process", "command", "network"}
        and a.hostname
        and a.hostname == b.hostname
        and _utc(b.event_timestamp) >= _utc(a.event_timestamp)
    ):
        factors.append(
            (
                "post_auth_activity",
                0.25,
                f"progression:{a.hostname}",
                f"{b.event_category.title()} activity occurred {int(dt_diff)}s after authentication event on '{a.hostname}'",
            )
        )
    return factors


def run_correlation_engine(db: Session, *, provenance: Optional[str] = None) -> Dict[str, Any]:
    corr_row = db.query(AppSetting).filter_by(key="correlation").first()
    corr_cfg = corr_row.value if corr_row else {}
    window_seconds = int(corr_cfg.get("window_seconds", 1800))
    min_score = float(corr_cfg.get("min_score_for_incident", 0.45))

    det_query = db.query(Detection).order_by(Detection.event_timestamp.asc())
    if provenance:
        det_query = det_query.filter(Detection.provenance == provenance)
    detections = det_query.all()

    if not detections:
        return {"correlations_created": 0, "incidents_created": 0, "correlation_ids": [], "incident_ids": []}

    ev_query = db.query(SecurityEvent)
    if provenance:
        ev_query = ev_query.filter(SecurityEvent.provenance == provenance)
    all_events = ev_query.all()
    events_by_id: Dict[str, SecurityEvent] = {e.event_id: e for e in all_events}

    # Build detection adjacency using Union-Find so related detections within window + shared anchors merge
    n = len(detections)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    def det_entities(det: Detection) -> Tuple[Set[str], Set[str], Set[str], Set[str]]:
        users, hosts, src_ips, dst_ips = set(), set(), set(), set()
        for eid in det.evidence_event_ids:
            ev = events_by_id.get(eid)
            if not ev:
                continue
            if ev.username:
                users.add(ev.username)
            if ev.hostname:
                hosts.add(ev.hostname)
            if ev.source_ip:
                src_ips.add(ev.source_ip)
            if ev.destination_ip:
                dst_ips.add(ev.destination_ip)
        return users, hosts, src_ips, dst_ips

    det_meta = [det_entities(d) for d in detections]

    for i in range(n):
        u1, h1, s1, d1 = det_meta[i]
        t1 = _utc(detections[i].event_timestamp)
        for j in range(i + 1, n):
            t2 = _utc(detections[j].event_timestamp)
            if abs((t2 - t1).total_seconds()) > window_seconds:
                continue
            u2, h2, s2, d2 = det_meta[j]
            shared_users = u1 & u2
            shared_hosts = h1 & h2
            shared_src = s1 & s2
            shared_dst = d1 & d2

            # Never group purely on a single IP across unrelated hosts/users.
            strong_link = bool(
                (shared_hosts and shared_users)
                or (shared_hosts and shared_src)
                or (shared_users and shared_src)
                or (shared_hosts and detections[i].category != detections[j].category)
                or (shared_dst and shared_hosts)
            )
            if strong_link:
                union(i, j)
```

---

## 5. Incident Management, Timeline, IOC Extraction & MITRE Mapping

### `incident_service.py` — `backend/app/services/incidents/incident_service.py`

```python
VALID_INCIDENT_STATUSES = [
    "New",
    "Under Investigation",
    "Escalated",
    "Resolved",
    "False Positive",
]


def update_incident_status(
    db: Session,
    incident: Incident,
    *,
    new_status: str,
    actor: str = "analyst",
    reason: Optional[str] = None,
) -> Incident:
    if new_status not in VALID_INCIDENT_STATUSES:
        raise ValueError(f"Invalid status '{new_status}'. Allowed: {', '.join(VALID_INCIDENT_STATUSES)}")
    prev = incident.status
    if prev == new_status:
        return incident
    incident.status = new_status
    incident.updated_at = datetime.now(timezone.utc)
    db.add(
        IncidentAudit(
            incident_id=incident.id,
            actor=actor,
            action="status_changed",
            previous_value=prev,
            new_value=new_status,
            detail=reason or f"Analyst updated status from '{prev}' to '{new_status}'",
        )
    )
    db.commit()
    db.refresh(incident)
    return incident
```

### `ioc_extractor.py` — `backend/app/services/ioc/ioc_extractor.py`

```python
def _classify_ipv4(ip_str: str) -> Optional[Tuple[str, bool]]:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    if ip_obj.version != 4:
        return None
    if any(ip_obj in net for net in RFC1918_OR_LOCAL_NETS):
        return ("private_rfc1918_or_local", True)
    return ("external_public", False)


def _is_valid_domain(domain: str) -> bool:
    lower = domain.lower().strip(".")
    if len(lower) > 253 or "." not in lower:
        return False
    # Ignore common file extensions mistaken for domains
    last_label = lower.rsplit(".", 1)[-1]
    if last_label in {"exe", "sh", "py", "ps1", "log", "json", "csv", "txt", "dll", "conf"}:
        return False
    return True
```

### `mitre_service.py` — `backend/app/services/mitre/mitre_service.py`

```python
ENTERPRISE_TACTICS_ORDER = [
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Credential Access",
    "Command and Control",
    "Exfiltration",
]

TECHNIQUE_PRIMARY_TACTIC = {
    "T1078": "Initial Access",
    "T1059": "Execution",
    "T1059.001": "Execution",
    "T1059.004": "Execution",
    "T1548": "Privilege Escalation",
    "T1110": "Credential Access",
    "T1003": "Credential Access",
    "T1071": "Command and Control",
    "T1105": "Command and Control",
    "T1041": "Exfiltration",
}
```

---

## 6. CIC-IDS2017 Machine Learning Pipeline & Schema Applicability Guard

### `ml_service.py` — `backend/app/services/ml/ml_service.py`

```python
def load_cicids2017_chunked(
    csv_paths: List[Path],
    *,
    chunksize: int = 50_000,
    max_per_class: Optional[int] = 15_000,
    random_state: int = 42,
) -> Tuple[pd.DataFrame, pd.Series, Dict[str, Any]]:
    if not csv_paths:
        raise ValueError("No CIC-IDS2017 CSV files were provided or found.")

    rng = np.random.default_rng(random_state)
    seen_hashes: Set[int] = set()
    class_frames: Dict[str, List[pd.DataFrame]] = {}
    class_counts: Counter = Counter()

    raw_rows_read = 0
    duplicates_removed = 0
    excluded_columns_log: Dict[str, str] = {}
    feature_columns: Optional[List[str]] = None

    for path in csv_paths:
        if not path.exists():
            raise ValueError(f"Dataset file not found: {path}")

        for chunk in pd.read_csv(path, chunksize=chunksize, low_memory=False, encoding="latin-1"):
            raw_rows_read += len(chunk)

            # Drop duplicate CIC-IDS2017 header column if present
            if " Fwd Header Length.1" in chunk.columns or "Fwd Header Length.1" in chunk.columns:
                dup_col = " Fwd Header Length.1" if " Fwd Header Length.1" in chunk.columns else "Fwd Header Length.1"
                chunk = chunk.drop(columns=[dup_col])
                excluded_columns_log["fwd_header_length_1"] = "Duplicate of Fwd Header Length in raw CIC-IDS2017 CSV"

            rename_map = {col: canonicalize_feature_name(col) for col in chunk.columns}
            chunk = chunk.rename(columns=rename_map)

            if chunk.columns.duplicated().any():
                dup_names = chunk.columns[chunk.columns.duplicated()].tolist()
                for dn in dup_names:
                    excluded_columns_log[f"{dn} (duplicate)"] = "Duplicate column name in raw CSV"
                chunk = chunk.loc[:, ~chunk.columns.duplicated()].copy()

            if "label" not in chunk.columns:
                raise ValueError(f"File '{path.name}' does not contain a 'Label' column.")

            chunk["label"] = chunk["label"].dropna().map(clean_attack_label)
            chunk = chunk[chunk["label"].notna() & (chunk["label"] != "") & (chunk["label"] != "nan")].copy()

            if feature_columns is None:
                feature_columns = [c for c in chunk.columns if c != "label"]

            for fc in feature_columns:
                if fc not in chunk.columns:
                    chunk[fc] = np.nan
            chunk = chunk[feature_columns + ["label"]].copy()

            for fc in feature_columns:
                chunk[fc] = pd.to_numeric(chunk[fc], errors="coerce")
            chunk[feature_columns] = chunk[feature_columns].replace([np.inf, -np.inf], np.nan)

            # Stream deduplication using row hashes
            row_hashes = pd.util.hash_pandas_object(chunk.fillna(-999999.0), index=False).tolist()
            keep_mask = []
            for rh in row_hashes:
                if rh in seen_hashes:
                    duplicates_removed += 1
                    keep_mask.append(False)
                else:
                    seen_hashes.add(rh)
                    keep_mask.append(True)

            dedup_chunk = chunk.loc[keep_mask].reset_index(drop=True)
            if dedup_chunk.empty:
                continue

            for lbl, grp in dedup_chunk.groupby("label"):
                lbl_str = str(lbl)
                if max_per_class is not None:
                    already = class_counts[lbl_str]
                    remaining = max_per_class - already
                    if remaining <= 0:
                        continue
                    if len(grp) > remaining:
                        idx = rng.choice(len(grp), size=remaining, replace=False)
                        grp = grp.iloc[idx]
                class_counts[lbl_str] += len(grp)
                class_frames.setdefault(lbl_str, []).append(grp)
```

```python
def train_and_compare_cicids_models(
    db: Session,
    *,
    X: pd.DataFrame,
    y_raw: pd.Series,
    prep_info: Dict[str, Any],
    dataset_name: str,
    dataset_source: str,
    dataset_version: str,
    algorithms: Optional[List[str]] = None,
    random_state: int = 42,
) -> Dict[str, Any]:
    """
    Train and compare candidate classifiers using strict stratified 60/20/20 Train/Validation/Test splits.
    Model selection uses Validation Macro F1 ONLY; the 20% Test set is strictly held out until final evaluation.
    """
    algos = algorithms or ["RandomForestClassifier", "ExtraTreesClassifier"]
    if len(X) < 50:
        raise ValueError("Dataset must contain at least 50 deduplicated rows for stratified train/val/test evaluation.")

    # Filter any class with fewer than 5 samples so stratified 60/20/20 split is mathematically valid
    counts = y_raw.value_counts()
    excluded_rare_classes = {str(k): int(v) for k, v in counts.items() if v < 5}
    if excluded_rare_classes:
        keep_mask = y_raw.isin([k for k, v in counts.items() if v >= 5])
        X = X.loc[keep_mask].reset_index(drop=True)
        y_raw = y_raw.loc[keep_mask].reset_index(drop=True)

    label_encoder = LabelEncoder()
    y = label_encoder.fit_transform(y_raw)
    classes = list(label_encoder.classes_)
    if len(classes) < 2:
        raise ValueError("Dataset must contain at least 2 distinct target classes with >= 5 samples each.")

    # Step 1: Split 80% train+val and 20% strictly held-out test
    outer_split = StratifiedShuffleSplit(n_splits=1, test_size=0.20, random_state=random_state)
    train_val_idx, test_idx = next(outer_split.split(X, y))
    X_tv, y_tv = X.iloc[train_val_idx].reset_index(drop=True), y[train_val_idx]
    X_test_raw, y_test = X.iloc[test_idx].reset_index(drop=True), y[test_idx]

    # Step 2: Split 80% train+val into 75% train (=60% overall) and 25% validation (=20% overall)
    inner_split = StratifiedShuffleSplit(n_splits=1, test_size=0.25, random_state=random_state)
    train_idx, val_idx = next(inner_split.split(X_tv, y_tv))
    X_train_raw, y_train = X_tv.iloc[train_idx].reset_index(drop=True), y_tv[train_idx]
    X_val_raw, y_val = X_tv.iloc[val_idx].reset_index(drop=True), y_tv[val_idx]

    # Step 3: Detect zero-variance / all-NaN columns ONLY from X_train (no leakage!)
    excluded_features = dict(prep_info.get("excluded_columns") or {})
    selected_features: List[str] = []
    for col in X_train_raw.columns:
        col_series = X_train_raw[col].dropna()
        if col_series.empty:
            excluded_features[col] = "All values missing/NaN in training split"
        elif col_series.nunique() <= 1:
            excluded_features[col] = "Zero-variance constant feature in training split"
        else:
            selected_features.append(col)

    X_train = X_train_raw[selected_features]
    X_val = X_val_raw[selected_features]
    X_test = X_test_raw[selected_features]

    # Verify zero exact row leakage across train/val/test
    h_train = set(pd.util.hash_pandas_object(X_train.fillna(-999999.0), index=False).tolist())
    h_val = set(pd.util.hash_pandas_object(X_val.fillna(-999999.0), index=False).tolist())
    h_test = set(pd.util.hash_pandas_object(X_test.fillna(-999999.0), index=False).tolist())
    overlap_train_test = len(h_train & h_test)
    overlap_train_val = len(h_train & h_val)

    trained_candidates: List[Dict[str, Any]] = []
    for algo in algos:
        estimator, hyperparams = _build_estimator(algo, random_state)
        pipeline = Pipeline(
            steps=[
                ("imputer", SimpleImputer(strategy="median")),
                ("classifier", estimator),
            ]
        )
        t_start = time.perf_counter()
        pipeline.fit(X_train, y_train)
        train_seconds = round(time.perf_counter() - t_start, 3)

        val_metrics = _compute_eval_bundle(pipeline, X_val, y_val, classes, selected_features, estimator)
        test_metrics = _compute_eval_bundle(pipeline, X_test, y_test, classes, selected_features, estimator)
        trained_candidates.append(
            {
                "algorithm": algo,
                "hyperparameters": hyperparams,
                "pipeline": pipeline,
                "train_seconds": train_seconds,
                "val_metrics": val_metrics,
                "test_metrics": test_metrics,
            }
        )

    # Select winning model strictly by Validation Macro F1-score
    best = max(trained_candidates, key=lambda c: (c["val_metrics"]["f1_macro"], c["val_metrics"]["recall_macro"]))
```

```python
def predict_for_security_event(db: Session, ev: SecurityEvent) -> Dict[str, Any]:
    active_model = (
        db.query(ModelVersion)
        .filter(ModelVersion.is_active.is_(True))
        .order_by(ModelVersion.created_at.desc())
        .first()
    )
    if not active_model:
        return {
            "applicable": False,
            "reason": "No trained ML model version is currently registered.",
        }

    # Never feed authentication or host endpoint logs into a network-flow classifier
    if ev.event_category != "network" or ev.source_type in {"linux_auth", "windows_event"}:
        return {
            "applicable": False,
            "model_version": active_model.version_id,
            "unsupported_input_type": f"{ev.source_type}/{ev.event_category}",
            "reason": (
                f"Unsupported input type '{ev.source_type}/{ev.event_category}': "
                f"Model '{active_model.version_id}' is trained strictly on CIC-IDS2017 network-flow telemetry "
                f"and cannot classify authentication or host endpoint logs."
            ),
        }
```

---

## 7. Local Evidence-Driven Investigation Engine & PDF Reporting

### `assistant_service.py` — `backend/app/services/investigation/assistant_service.py`

```python
def _derive_threat_classification(
    dets: List[Dict[str, Any]],
    ml_predictions: List[Dict[str, Any]],
) -> Dict[str, Any]:
    rule_ids = {d["rule_id"] for d in dets}
    categories = sorted({d["category"] for d in dets})
    ml_attack_labels = sorted(
        {p["predicted_label"] for p in ml_predictions if str(p.get("predicted_label", "")).upper() != "BENIGN"}
    )

    if {"RULE-AUTH-001", "RULE-AUTH-002"}.issubset(rule_ids) and (
        "RULE-PROC-001" in rule_ids or "RULE-CMD-001" in rule_ids or "RULE-NET-001" in rule_ids
    ):
        primary_class = "Multi-Stage Credential Compromise & Post-Authentication Activity"
    elif "RULE-AUTH-002" in rule_ids:
        primary_class = "Suspicious Authentication Success Following Failures"
    elif "RULE-AUTH-001" in rule_ids:
        primary_class = "Credential Brute-Force Attempt"
    elif "RULE-PROC-001" in rule_ids or "RULE-CMD-001" in rule_ids:
        primary_class = "Suspicious Host Execution / Credential Access"
    elif "RULE-NET-001" in rule_ids:
        primary_class = "Anomalous External Outbound Communication"
    elif ml_attack_labels:
        primary_class = f"ML Network-Flow Threat: {', '.join(ml_attack_labels)}"
    else:
        primary_class = "Correlated Security Activity (Rule-Derived)"

    return {
        "primary_classification": primary_class,
        "detection_categories": categories,
        "rule_ids": sorted(rule_ids),
        "ml_flow_classifications": ml_attack_labels,
        "ml_applicability_note": (
            f"{len(ml_predictions)} network-flow event(s) classified by trained CIC-IDS2017 model."
            if ml_predictions
            else "Network-flow ML classifier not applicable to host/authentication log schemas; classification relies on explainable rules and correlation."
        ),
    }


def run_investigation_assistant(
    db: Session,
    incident: Incident,
    *,
    focus_question: Optional[str] = None,
) -> Dict[str, Any]:
    context = build_incident_evidence_context(db, incident)
    if not context["timeline_events"]:
        raise InferenceConfigError(
            f"Incident {incident.incident_id} has no linked security events in the database to investigate."
        )

    report_payload = _build_local_investigation_report(db, context, focus_question=focus_question)
    all_cited = [e["event_id"] for e in context["timeline_events"]]

    session = InvestigationSession(
        session_id=f"inv-{uuid.uuid4().hex[:12]}",
        incident_id=incident.id,
        provider=report_payload["metadata"]["provider"],
        model_name=report_payload["metadata"]["model_id"],
    )
    db.add(session)
    db.flush()

    db.add(
        InvestigationMessage(
            session_id=session.id,
            role="assistant",
            content=_report_to_summary_text(report_payload),
            evidence_refs=all_cited,
            structured_payload=report_payload,
            is_suggestion=True,
            is_llm_generated=False,
        )
    )
    db.commit()
    db.refresh(session)

    return {
        "session_id": session.session_id,
        "incident_id": incident.incident_id,
        "provider": session.provider,
        "model_name": session.model_name,
        "is_llm_generated": False,
        "evidence_refs": all_cited,
        "report": report_payload,
    }
```

### `report_service.py` — `backend/app/services/reporting/report_service.py`

```python
def generate_incident_report(
    db: Session,
    incident: Incident,
    *,
    report_format: str = "json",
    generated_by: str = "analyst",
) -> Report:
    fmt = report_format.lower().strip()
    if fmt not in {"json", "pdf"}:
        raise ValueError("report_format must be 'json' or 'pdf'")

    settings = get_settings()
    reports_dir = settings.resolve_path(settings.reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)

    payload = build_incident_report_payload(db, incident)
    report_id = f"rep-{uuid.uuid4().hex[:12]}"
    file_path = (reports_dir / f"{incident.incident_id}_{report_id}.{fmt}").resolve()

    if fmt == "json":
        file_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    else:
        _render_pdf(payload, file_path)

    report = Report(
        report_id=report_id,
        incident_id=incident.id,
        report_format=fmt,
        file_path=str(file_path),
        generated_by=generated_by,
        summary_snapshot={
            "incident_id": incident.incident_id,
            "severity": incident.severity,
            "status": incident.status,
            "event_count": payload["6_evidence_overview"]["total_linked_events"],
            "detection_count": payload["6_evidence_overview"]["total_related_detections"],
        },
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return report
```

---

## 8. Key FastAPI Route Handlers

### `sources.py` — `backend/app/api/routes/sources.py`

```python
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


@router.delete("/demo/clear")
def clear_demo(confirm: bool = Query(False), db: Session = Depends(get_db)):
    if not confirm:
        raise HTTPException(
            status_code=400,
            detail="Clearing demonstration data requires confirm=true query parameter.",
        )
    return clear_demonstration_data(db)
```

### `incidents.py` — `backend/app/api/routes/incidents.py`

```python
@router.patch("/{incident_id}/status")
def patch_incident_status(incident_id: str, body: StatusUpdateBody, db: Session = Depends(get_db)):
    inc = db.query(Incident).filter_by(incident_id=incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    try:
        updated = update_incident_status(db, inc, new_status=body.status, actor=body.actor, reason=body.reason)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"incident_id": updated.incident_id, "status": updated.status}


@router.post("/{incident_id}/notes")
def post_incident_note(incident_id: str, body: NoteCreateBody, db: Session = Depends(get_db)):
    inc = db.query(Incident).filter_by(incident_id=incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident '{incident_id}' not found")
    try:
        note = add_incident_note(db, inc, content=body.content, author=body.author)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {
        "id": note.id,
        "author": note.author,
        "content": note.content,
        "created_at": _iso(note.created_at),
    }
```

---

## 9. Frontend Core Architecture, API Client & Interactive Visualizations

### `App.tsx` — `frontend/src/App.tsx`

```tsx
const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      refetchOnWindowFocus: false,
    },
  },
});

export const App: React.FC = () => {
  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <Routes>
          <Route element={<AppLayout />}>
            <Route path="/" element={<OverviewPage />} />
            <Route path="/events" element={<EventExplorerPage />} />
            <Route path="/sources" element={<DataSourcesPage />} />
            <Route path="/detections" element={<DetectionsPage />} />
            <Route path="/correlations" element={<CorrelationsPage />} />
            <Route path="/investigation" element={<InvestigationWorkspacePage />} />
            <Route path="/incidents" element={<InvestigationWorkspacePage defaultTab="overview" />} />
            <Route path="/timeline" element={<InvestigationWorkspacePage defaultTab="timeline" />} />
            <Route path="/threat-intel" element={<ThreatIntelPage />} />
            <Route path="/mitre" element={<ThreatIntelPage defaultTab="mitre" />} />
            <Route path="/iocs" element={<ThreatIntelPage defaultTab="iocs" />} />
            <Route path="/ml-evaluation" element={<MlEvaluationPage />} />
            <Route path="/assistant" element={<AssistantPage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/settings" element={<SettingsPage />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </QueryClientProvider>
  );
};
```

### `api.ts` — `frontend/src/services/api.ts`

```ts
const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000").replace(/\/$/, "");

export async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const url = `${API_BASE_URL}${path.startsWith("/") ? path : `/${path}`}`;
  const isFormData = typeof FormData !== "undefined" && init?.body instanceof FormData;
  const headers: HeadersInit = isFormData
    ? init?.headers || {}
    : {
        "Content-Type": "application/json",
        ...(init?.headers || {}),
      };

  const response = await fetch(url, {
    ...init,
    headers,
  });

  if (!response.ok) {
    let detail = `Request failed with HTTP ${response.status}`;
    try {
      const errBody = await response.json();
      if (errBody?.detail) {
        detail = typeof errBody.detail === "string" ? errBody.detail : JSON.stringify(errBody.detail);
      }
    } catch {
      // ignore non-json error body
    }
    throw new Error(detail);
  }

  return response.json() as Promise<T>;
}
```

### `IncidentFlowGraph.tsx` — `frontend/src/diagrams/IncidentFlowGraph.tsx`

```tsx
const COLUMN_ORDER: Record<GraphEntityType, number> = {
  ip: 0,
  account: 0,
  host: 1,
  process: 1,
  domain: 1,
  event: 2,
  detection: 3,
  incident: 4,
};

export const IncidentFlowGraph: React.FC<Props> = ({
  nodes,
  edges,
  heightClass = "h-[460px]",
}) => {
  const [hiddenTypes, setHiddenTypes] = useState<Set<GraphEntityType>>(new Set());
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);
  const [showEdgeLabels, setShowEdgeLabels] = useState(true);

  const { flowNodes, flowEdges } = useMemo(() => {
    const visibleNodes = nodes.filter((n) => !hiddenTypes.has(n.node_type));
    const visibleIds = new Set(visibleNodes.map((n) => n.id));

    // Group into columns for crisp deterministic left-to-right kill-chain layout
    const colBuckets: Record<number, GraphNode[]> = { 0: [], 1: [], 2: [], 3: [], 4: [] };
    visibleNodes.forEach((n) => {
      const col = COLUMN_ORDER[n.node_type] ?? 2;
      colBuckets[col].push(n);
    });

    const rfNodes: Node[] = [];
    Object.entries(colBuckets).forEach(([colIdxStr, colList]) => {
      const colIdx = Number(colIdxStr);
      const x = colIdx * 235 + 30;
      colList.forEach((n, rowIdx) => {
        const meta = ENTITY_META[n.node_type] || ENTITY_META.event;
        const isDark = n.node_type === "incident";
        const isSelected = selectedNode?.id === n.id;
        rfNodes.push({
          id: n.id,
          position: { x, y: rowIdx * 76 + 30 },
          data: {
            raw: n,
            label: (
              <div className="text-left leading-tight">
                <div
                  className={`text-[9px] font-mono font-semibold tracking-wider ${
                    isDark ? "text-slate-300" : "text-slate-500"
                  }`}
                >
                  {meta.label}
                  {n.severity ? ` • ${n.severity.toUpperCase()}` : ""}
                </div>
                <div
                  className={`text-[11px] font-medium truncate max-w-[165px] ${
                    isDark ? "text-white" : "text-slate-900"
                  }`}
                >
                  {n.label}
                </div>
                {n.subtitle && n.subtitle !== n.label && (
                  <div
                    className={`text-[10px] font-mono truncate max-w-[165px] ${
                      isDark ? "text-slate-300" : "text-slate-500"
                    }`}
                  >
                    {n.subtitle}
                  </div>
                )}
              </div>
            ),
          },
          style: {
            backgroundColor: meta.bg,
            border: `${isSelected ? 2.5 : 1.5}px solid ${isSelected ? "#0F1E36" : meta.border}`,
            borderRadius: n.node_type === "ip" || n.node_type === "account" || n.node_type === "domain" ? "9999px" : "4px",
            padding: "6px 12px",
            width: 195,
            boxShadow: isSelected ? "0 0 0 2px rgba(37,87,138,0.25)" : "none",
          },
        });
      });
    });
```

### `AssistantPage.tsx` — `frontend/src/pages/AssistantPage.tsx`

```tsx
  const startMut = useMutation({
    mutationFn: async () => {
      setPipelineStage({ step: 1, detail: `Fetching database timeline for ${selectedIncidentId}...` });
      const tl = await apiFetch<{ timeline?: unknown[] }>(
        `/api/incidents/${selectedIncidentId}/timeline`
      ).catch(() => ({ timeline: [] }));
      await sleep(320);

      setPipelineStage({
        step: 2,
        detail: `Loaded ${tl.timeline?.length ?? 0} verified event(s); inspecting correlated entity graph...`,
      });
      const gr = await apiFetch<{ graph?: { nodes?: unknown[]; edges?: unknown[] } }>(
        `/api/incidents/${selectedIncidentId}/graph`
      ).catch(() => ({ graph: { nodes: [], edges: [] } }));
      await sleep(320);

      setPipelineStage({
        step: 3,
        detail: `Mapped ${gr.graph?.nodes?.length ?? 0} nodes / ${gr.graph?.edges?.length ?? 0} edges; running rule, MITRE & ML analysis...`,
      });
      const res = await apiFetch<{ session_id: string; report: LocalInvestigationReport }>(
        "/api/assistant/investigate",
        {
          method: "POST",
          body: JSON.stringify({
            incident_id: selectedIncidentId,
            focus_question: focusQuestion.trim() || undefined,
          }),
        }
      );

      setPipelineStage({ step: 4, detail: "Formatting charts, attack kill-chain & evidence matrix..." });
      await sleep(280);
      return res;
    },
    onSuccess: (res) => {
      setPipelineStage({ step: 0, detail: "" });
      setSelectedSessionId(res.session_id);
      setFocusQuestion("");
      setActiveTab("findings");
      queryClient.invalidateQueries({ queryKey: ["ai-investigations", selectedIncidentId] });
    },
    onError: () => {
      setPipelineStage({ step: 0, detail: "" });
    },
  });
```

### `MlEvaluationPage.tsx` — `frontend/src/pages/MlEvaluationPage.tsx`

```tsx
  const multiCicidsMut = useMutation({
    mutationFn: () =>
      apiFetch<{
        winning_version_id: string;
        winning_algorithm: string;
        dataset_summary: { raw_rows_read: number; duplicates_removed: number; selected_rows: number };
      }>("/api/ml/train-cicids2017", {
        method: "POST",
        body: JSON.stringify({
          algorithms: compareAlgos.length > 0 ? compareAlgos : ["RandomForestClassifier"],
          max_per_class: maxPerClass > 0 ? maxPerClass : null,
          random_state: 42,
        }),
      }),
    onSuccess: (res) => {
      setSelectedVersionId(res.winning_version_id || "");
      queryClient.invalidateQueries({ queryKey: ["ml-models"] });
      queryClient.invalidateQueries({ queryKey: ["health"] });
    },
  });

  const predictFlowMut = useMutation({
    mutationFn: (row: SampleFlowRow) =>
      apiFetch<PredictFlowResult>("/api/ml/predict-flow", {
        method: "POST",
        body: JSON.stringify({ features: row.features }),
      }),
  });
```
