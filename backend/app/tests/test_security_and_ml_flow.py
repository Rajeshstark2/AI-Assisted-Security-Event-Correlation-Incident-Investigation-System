import json
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd

from app.models.entities import Correlation, SecurityEvent
from app.services.correlation.correlation_engine import run_correlation_engine
from app.services.detection.detection_engine import run_detection_engine
from app.services.ingestion.ingestion_service import ingest_content
from app.services.ml.ml_service import (
    predict_for_security_event,
    train_and_evaluate_model,
)


def _sample_cic_flow_dataframe(rows_per_class: int = 30) -> pd.DataFrame:
    rng = np.random.default_rng(7)
    records = []
    for _ in range(rows_per_class):
        records.append(
            {
                "Destination Port": int(rng.choice([80, 443])),
                "Flow Duration": float(rng.uniform(500, 12000)),
                "Total Fwd Packets": int(rng.integers(2, 12)),
                "Total Backward Packets": int(rng.integers(2, 12)),
                "Total Length of Fwd Packets": float(rng.uniform(120, 2200)),
                "Total Length of Bwd Packets": float(rng.uniform(150, 4800)),
                "Flow Bytes/s": float(rng.uniform(800, 9000)),
                "Flow Packets/s": float(rng.uniform(5, 60)),
                "Label": "BENIGN",
            }
        )
        records.append(
            {
                "Destination Port": 80,
                "Flow Duration": float(rng.uniform(1800000, 4500000)),
                "Total Fwd Packets": int(rng.integers(220, 520)),
                "Total Backward Packets": int(rng.integers(10, 40)),
                "Total Length of Fwd Packets": float(rng.uniform(450000, 1100000)),
                "Total Length of Bwd Packets": float(rng.uniform(1200, 3800)),
                "Flow Bytes/s": float(rng.uniform(250000, 850000)),
                "Flow Packets/s": float(rng.uniform(180, 600)),
                "Label": "DDoS",
            }
        )
        records.append(
            {
                "Destination Port": int(rng.integers(1, 1024)),
                "Flow Duration": float(rng.uniform(40, 600)),
                "Total Fwd Packets": int(rng.integers(1, 3)),
                "Total Backward Packets": 1,
                "Total Length of Fwd Packets": float(rng.uniform(40, 120)),
                "Total Length of Bwd Packets": 40.0,
                "Flow Bytes/s": float(rng.uniform(100000, 450000)),
                "Flow Packets/s": float(rng.uniform(1500, 5000)),
                "Label": "PortScan",
            }
        )
    return pd.DataFrame(records)


def test_ml_flow_training_and_prediction_applicability(db_session, tmp_path, monkeypatch):
    from app.core.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "ml_artifacts_dir", str(tmp_path / "ml_artifacts"))

    df = _sample_cic_flow_dataframe(rows_per_class=40)
    mv = train_and_evaluate_model(
        db_session,
        df=df,
        label_column="Label",
        dataset_name="CIC-IDS2017 Schema Test",
        dataset_source="Unit Test Fixture",
        dataset_version="test-v1",
        label_definition="CIC-IDS2017 flow classes",
        algorithm="RandomForestClassifier",
    )
    assert mv.algorithm == "RandomForestClassifier"
    assert len(mv.evaluations) == 1
    assert mv.evaluations[0].accuracy > 0.8
    assert mv.evaluations[0].extra_metrics["preprocessing"]["train_test_overlap"] == 0
    assert mv.evaluations[0].extra_metrics["validation_metrics"]["f1_macro"] > 0.8

    # Ingest a network event WITH flow features -> applicable=True
    flow_event = [
        {
            "event_timestamp": "2026-12-10T12:00:00Z",
            "hostname": "gw-01",
            "source_ip": "10.0.0.5",
            "destination_ip": "203.0.113.45",
            "destination_port": 80,
            "event_category": "network",
            "event_action": "outbound_connection",
            "event_outcome": "success",
            "flow_duration": 2500000,
            "total_fwd_packets": 400,
            "total_backward_packets": 20,
            "total_length_of_fwd_packets": 850000,
            "total_length_of_bwd_packets": 2200,
            "flow_bytes_s": 500000,
            "flow_packets_s": 300,
        }
    ]
    ingest_content(
        db_session,
        raw_bytes=json.dumps(flow_event).encode("utf-8"),
        filename="flow.json",
        source_type="json",
        source_name="Flow Source",
        dataset_name="flow_test",
        provenance="real_import",
    )
    ev = db_session.query(SecurityEvent).first()
    pred = predict_for_security_event(db_session, ev)
    assert pred["applicable"] is True
    assert "predicted_label" in pred


def test_correlation_does_not_merge_unrelated_hosts_on_same_ip_only(db_session):
    base = datetime(2026, 12, 10, 14, 0, 0, tzinfo=timezone.utc)
    events = []
    # Host A brute-force for user alice from IP 198.51.100.55
    for i in range(5):
        events.append(
            {
                "event_timestamp": (base + timedelta(seconds=i * 10)).isoformat(),
                "hostname": "host-alpha",
                "username": "alice",
                "source_ip": "198.51.100.55",
                "event_category": "authentication",
                "event_action": "ssh_login_failed",
                "event_outcome": "failure",
            }
        )
    # Unrelated Host B brute-force for user bob from same NAT IP 198.51.100.55
    for i in range(5):
        events.append(
            {
                "event_timestamp": (base + timedelta(seconds=60 + i * 10)).isoformat(),
                "hostname": "host-beta",
                "username": "bob",
                "source_ip": "198.51.100.55",
                "event_category": "authentication",
                "event_action": "ssh_login_failed",
                "event_outcome": "failure",
            }
        )

    ingest_content(
        db_session,
        raw_bytes=json.dumps(events).encode("utf-8"),
        filename="two_hosts.json",
        source_type="json",
        source_name="Two Hosts",
        dataset_name="two_hosts_ds",
        provenance="real_import",
    )
    det = run_detection_engine(db_session)
    assert det["detections_created"] == 2

    corr = run_correlation_engine(db_session)
    assert corr["correlations_created"] == 2
    assert db_session.query(Correlation).count() == 2
