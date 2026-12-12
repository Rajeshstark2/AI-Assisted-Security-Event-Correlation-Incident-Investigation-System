from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class DataSource(Base):
    __tablename__ = "data_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    provenance: Mapped[str] = mapped_column(String(64), nullable=False, default="real_import")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    imports: Mapped[List["DatasetImport"]] = relationship(back_populates="data_source", cascade="all, delete-orphan")
    events: Mapped[List["SecurityEvent"]] = relationship(back_populates="data_source")


class DatasetImport(Base):
    __tablename__ = "dataset_imports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    data_source_id: Mapped[int] = mapped_column(ForeignKey("data_sources.id", ondelete="CASCADE"), nullable=False, index=True)
    filename: Mapped[str] = mapped_column(String(255), nullable=False)
    file_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    file_sha256: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    dataset_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    provenance: Mapped[str] = mapped_column(String(64), nullable=False, default="real_import", index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="completed")
    total_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    successful_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rejected_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duplicate_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    parsing_errors: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    data_source: Mapped["DataSource"] = relationship(back_populates="imports")
    events: Mapped[List["SecurityEvent"]] = relationship(back_populates="dataset_import", cascade="all, delete-orphan")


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


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    mitre_technique_id: Mapped[Optional[str]] = mapped_column(String(32), nullable=True, index=True)
    conditions_config: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    recommended_steps: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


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


class EventRelationship(Base):
    __tablename__ = "event_relationships"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    correlation_id: Mapped[int] = mapped_column(ForeignKey("correlations.id", ondelete="CASCADE"), nullable=False, index=True)
    source_event_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target_event_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    relationship_type: Mapped[str] = mapped_column(String(64), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    weight: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    shared_key: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    correlation: Mapped["Correlation"] = relationship(back_populates="relationships")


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

    event_links: Mapped[List["IncidentEvent"]] = relationship(back_populates="incident", cascade="all, delete-orphan")
    notes: Mapped[List["IncidentNote"]] = relationship(back_populates="incident", cascade="all, delete-orphan")
    audit_logs: Mapped[List["IncidentAudit"]] = relationship(back_populates="incident", cascade="all, delete-orphan")
    iocs: Mapped[List["IOC"]] = relationship(back_populates="incident", cascade="all, delete-orphan")
    reports: Mapped[List["Report"]] = relationship(back_populates="incident", cascade="all, delete-orphan")
    investigation_sessions: Mapped[List["InvestigationSession"]] = relationship(
        back_populates="incident", cascade="all, delete-orphan"
    )


class IncidentEvent(Base):
    __tablename__ = "incident_events"
    __table_args__ = (UniqueConstraint("incident_id", "event_id", name="uq_incident_event"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    event_id: Mapped[int] = mapped_column(ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False, index=True)
    detection_id: Mapped[Optional[int]] = mapped_column(ForeignKey("detections.id", ondelete="SET NULL"), nullable=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="evidence")

    incident: Mapped["Incident"] = relationship(back_populates="event_links")
    event: Mapped["SecurityEvent"] = relationship(back_populates="incident_links")


class IncidentNote(Base):
    __tablename__ = "incident_notes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    author: Mapped[str] = mapped_column(String(128), nullable=False, default="analyst")
    content: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident: Mapped["Incident"] = relationship(back_populates="notes")


class IncidentAudit(Base):
    __tablename__ = "incident_audits"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    actor: Mapped[str] = mapped_column(String(128), nullable=False, default="analyst")
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    previous_value: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    new_value: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident: Mapped["Incident"] = relationship(back_populates="audit_logs")


class IOC(Base):
    __tablename__ = "iocs"
    __table_args__ = (
        UniqueConstraint("ioc_type", "ioc_value", "source_event_id", name="uq_ioc_event_value"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ioc_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    ioc_value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    context_classification: Mapped[str] = mapped_column(String(64), nullable=False)
    is_private_or_internal: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    source_event_id: Mapped[int] = mapped_column(ForeignKey("security_events.id", ondelete="CASCADE"), nullable=False, index=True)
    incident_id: Mapped[Optional[int]] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=True, index=True)
    first_observed: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_observed: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    extraction_method: Mapped[str] = mapped_column(String(128), nullable=False)
    provenance: Mapped[str] = mapped_column(String(64), nullable=False, default="real_import")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident: Mapped[Optional["Incident"]] = relationship(back_populates="iocs")


class MitreTechnique(Base):
    __tablename__ = "mitre_techniques"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    technique_id: Mapped[str] = mapped_column(String(32), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    tactic: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    url: Mapped[str] = mapped_column(String(512), nullable=False)
    data_source: Mapped[str] = mapped_column(String(128), nullable=False, default="MITRE ATT&CK Enterprise v16 Reference")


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


class InvestigationSession(Base):
    __tablename__ = "investigation_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    model_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident: Mapped["Incident"] = relationship(back_populates="investigation_sessions")
    messages: Mapped[List["InvestigationMessage"]] = relationship(back_populates="session", cascade="all, delete-orphan")


class InvestigationMessage(Base):
    __tablename__ = "investigation_messages"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    session_id: Mapped[int] = mapped_column(ForeignKey("investigation_sessions.id", ondelete="CASCADE"), nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(32), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_refs: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    structured_payload: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    is_suggestion: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_llm_generated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    session: Mapped["InvestigationSession"] = relationship(back_populates="messages")


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False, index=True)
    report_format: Mapped[str] = mapped_column(String(16), nullable=False)
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    generated_by: Mapped[str] = mapped_column(String(128), nullable=False, default="analyst")
    summary_snapshot: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    incident: Mapped["Incident"] = relationship(back_populates="reports")


class AppSetting(Base):
    __tablename__ = "app_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    key: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    value: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
