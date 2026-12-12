def test_visual_intelligence_backend_payloads(client):
    # Load demo scenario to populate real DB records
    load_resp = client.post("/api/sources/demo/load")
    assert load_resp.status_code == 200
    incident_id = load_resp.json()["analysis"]["correlation"]["incident_ids"][0]

    # 1. Overview analytics includes interval, top threats, source health, and honest GeoIP
    ov = client.get("/api/analytics/overview?interval=minute").json()
    assert ov["interval_used"] == "minute"
    assert len(ov["charts"]["event_volume"]) >= 1
    assert "detected_events" in ov["charts"]["event_volume"][0]
    assert len(ov["top_detected_threats"]) >= 1
    assert len(ov["data_source_health"]) >= 1
    assert ov["geoip"]["ip_summary"]["resolved_locations"] == 0
    assert ov["geoip"]["ip_summary"]["documentation_test_net"] >= 1

    # 2. Incident graph returns multi-entity nodes & explainable edges
    inc_graph = client.get(f"/api/incidents/{incident_id}/graph").json()
    node_types = {n["node_type"] for n in inc_graph["graph"]["nodes"]}
    assert {"incident", "detection", "event", "host", "account", "ip", "process"}.issubset(node_types)
    assert len(inc_graph["graph"]["edges"]) >= 5

    # 3. MITRE matrix returns tactics & detected technique counts
    mitre = client.get("/api/mitre").json()
    assert mitre["knowledge_base"]["detected_techniques"] >= 4
    assert len(mitre["matrix"]) >= 4

    # 4. IOC explorer returns trust tiers, type distribution, and graph
    iocs = client.get("/api/iocs").json()
    assert len(iocs["analytics"]["type_distribution"]) >= 3
    assert iocs["analytics"]["tier_summary"]["external_intel_validated"] == 0
    assert len(iocs["graph"]["nodes"]) > 0

    # 5. Detections analytics includes trends, severity distribution, and related incident ID
    dets = client.get("/api/detections").json()
    assert len(dets["analytics"]["trends_over_time"]) >= 1
    assert dets["detections"][0]["related_incident_id"] == incident_id

    # 6. ML evaluation includes ROC curves, PR curves, feature importance, and real CIC-IDS2017 local discovery
    local_ds = client.get("/api/ml/local-datasets").json()["datasets"]
    ddos_files = [d for d in local_ds if "DDos" in d["filename"]]
    assert len(ddos_files) >= 1

    sample_flows = client.get(f"/api/ml/sample-flows/{ddos_files[0]['filename']}?limit=3")
    assert sample_flows.status_code == 200
    assert len(sample_flows.json()["samples"]) == 3

    tr = client.post(
        "/api/ml/train-local",
        json={
            "filename": ddos_files[0]["filename"],
            "algorithm": "RandomForestClassifier",
            "max_rows": 4000,
        },
    )
    assert tr.status_code == 200
    assert "DDos" in tr.json()["dataset_name"]

    models = client.get("/api/ml/models").json()["models"]
    extra = models[0]["evaluation"]["extra_metrics"]
    assert len(extra["roc_curves"]) >= 2
    assert len(extra["pr_curves"]) >= 2
    assert len(extra["feature_importance"]) >= 8

    # 7. Uploading CIC-IDS2017 feature CSV to /api/sources/upload returns clear guidance
    cic_header = " Destination Port, Flow Duration, Total Fwd Packets, Label\n80,100,2,BENIGN\n"
    bad_up = client.post(
        "/api/sources/upload",
        files={"file": ("cic.csv", cic_header.encode("utf-8"), "text/csv")},
        data={"source_type": "csv", "source_name": "test", "dataset_name": "cic", "provenance": "real_import"},
    )
    assert bad_up.status_code == 400
    assert "ML Evaluation" in bad_up.json()["detail"]
