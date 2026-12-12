import io
import json

import numpy as np
import pandas as pd


def _build_cic_csv_bytes() -> bytes:
    rng = np.random.default_rng(11)
    rows = []
    for _ in range(30):
        rows.append(
            {
                "Destination Port": 443,
                "Flow Duration": float(rng.uniform(400, 9000)),
                "Total Fwd Packets": int(rng.integers(2, 10)),
                "Total Backward Packets": int(rng.integers(2, 10)),
                "Total Length of Fwd Packets": float(rng.uniform(100, 1800)),
                "Total Length of Bwd Packets": float(rng.uniform(100, 4200)),
                "Flow Bytes/s": float(rng.uniform(500, 6000)),
                "Flow Packets/s": float(rng.uniform(4, 45)),
                "Label": "BENIGN",
            }
        )
        rows.append(
            {
                "Destination Port": 80,
                "Flow Duration": float(rng.uniform(1800000, 4200000)),
                "Total Fwd Packets": int(rng.integers(200, 500)),
                "Total Backward Packets": int(rng.integers(10, 35)),
                "Total Length of Fwd Packets": float(rng.uniform(420000, 950000)),
                "Total Length of Bwd Packets": float(rng.uniform(1000, 3200)),
                "Flow Bytes/s": float(rng.uniform(220000, 750000)),
                "Flow Packets/s": float(rng.uniform(160, 550)),
                "Label": "DoS Hulk",
            }
        )
    buf = io.StringIO()
    pd.DataFrame(rows).to_csv(buf, index=False)
    return buf.getvalue().encode("utf-8")


def test_end_to_end_demo_pipeline_ml_local_investigation_and_reports(client):
    # 1. Load controlled synthetic demonstration scenario via API
    load_resp = client.post("/api/sources/demo/load")
    assert load_resp.status_code == 200
    load_data = load_resp.json()
    assert load_data["successful_records"] == 10
    assert load_data["provenance"] == "synthetic_lab"
    assert load_data["analysis"]["detection"]["detections_created"] >= 4
    assert load_data["analysis"]["correlation"]["incidents_created"] == 1

    incident_id = load_data["analysis"]["correlation"]["incident_ids"][0]

    # 2. Verify analytics overview reflects real DB records and marks demonstration data
    ov_resp = client.get("/api/analytics/overview")
    assert ov_resp.status_code == 200
    ov = ov_resp.json()
    assert ov["kpis"]["total_ingested_events"] == 10
    assert ov["kpis"]["open_incidents"] == 1
    assert ov["provenance_summary"]["contains_demonstration_data"] is True

    # 3. Train ML classifier on CIC-IDS2017 CSV schema & test flow prediction + auth rejection
    csv_bytes = _build_cic_csv_bytes()
    ml_resp = client.post(
        "/api/ml/train-csv",
        files={"file": ("cic_sample.csv", csv_bytes, "text/csv")},
        data={
            "dataset_name": "CIC-IDS2017",
            "dataset_source": "Unit Test",
            "label_column": "Label",
            "algorithm": "RandomForestClassifier",
            "max_rows": "5000",
        },
    )
    assert ml_resp.status_code == 200
    models_resp = client.get("/api/ml/models")
    assert models_resp.status_code == 200
    models = models_resp.json()["models"]
    assert len(models) == 1
    assert models[0]["evaluation"]["confusion_matrix"]["matrix"]

    # Direct flow prediction works on compatible numeric features
    flow_pred = client.post(
        "/api/ml/predict-flow",
        json={
            "features": {
                "Destination Port": 80,
                "Flow Duration": 3100000,
                "Total Fwd Packets": 380,
                "Total Backward Packets": 22,
                "Total Length of Fwd Packets": 760000,
                "Total Length of Bwd Packets": 2400,
                "Flow Bytes/s": 540000,
                "Flow Packets/s": 390,
            }
        },
    )
    assert flow_pred.status_code == 200
    assert flow_pred.json()["applicable"] is True
    assert flow_pred.json()["predicted_label"] == "DoS Hulk"

    # Authentication log events must not be forced through network-flow ML classifier
    ev_list = client.get("/api/events?category=authentication").json()["events"]
    pred_resp = client.post(f"/api/events/{ev_list[0]['event_id']}/ml-predict")
    assert pred_resp.status_code == 200
    assert pred_resp.json()["applicable"] is False

    # 4. Run Local Evidence-Driven Investigation Engine (zero external APIs)
    status_resp = client.get("/api/assistant/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["external_api_used"] is False
    assert status_resp.json()["available"] is True

    ast_resp = client.post(
        "/api/assistant/investigate",
        json={"incident_id": incident_id, "focus_question": "credential compromise"},
    )
    assert ast_resp.status_code == 200
    ast_data = ast_resp.json()
    assert ast_data["is_llm_generated"] is False
    report = ast_data["report"]
    assert report["report_type"] == "local_evidence_investigation"
    assert report["metadata"]["external_api_used"] is False
    assert report["threat_classification"]["primary_classification"]
    assert len(report["confirmed_observations"]) >= 1
    assert len(report["possible_attack_hypotheses"]) >= 1
    assert len(report["graph"]["nodes"]) >= 3
    assert len(ast_data["evidence_refs"]) >= 1

    # Verify saved investigation retrieval
    saved_resp = client.get(f"/api/assistant/investigations/{incident_id}")
    assert saved_resp.status_code == 200
    assert len(saved_resp.json()["investigations"]) == 1

    # 5. Generate JSON and PDF reports and verify download
    json_rep = client.post("/api/reports/generate", json={"incident_id": incident_id, "report_format": "json"})
    assert json_rep.status_code == 200
    json_dl = client.get(f"/api/reports/{json_rep.json()['report_id']}/download")
    assert json_dl.status_code == 200
    assert json_dl.json()["1_incident_identification"]["incident_id"] == incident_id

    pdf_rep = client.post("/api/reports/generate", json={"incident_id": incident_id, "report_format": "pdf"})
    assert pdf_rep.status_code == 200
    pdf_dl = client.get(f"/api/reports/{pdf_rep.json()['report_id']}/download")
    assert pdf_dl.status_code == 200
    assert pdf_dl.content.startswith(b"%PDF")

    # 6. Clear demonstration data requires confirm=true and cleans only synthetic rows
    fail_clear = client.delete("/api/sources/demo/clear")
    assert fail_clear.status_code == 400
    ok_clear = client.delete("/api/sources/demo/clear?confirm=true")
    assert ok_clear.status_code == 200
    assert ok_clear.json()["events_deleted"] == 10
    assert client.get("/api/events").json()["total"] == 0
