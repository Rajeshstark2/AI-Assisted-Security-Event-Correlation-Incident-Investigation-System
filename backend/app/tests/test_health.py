from fastapi.testclient import TestClient

from app.main import app


def test_health_endpoint():
    with TestClient(app) as client:
        response = client.get("/api/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] in ("ok", "degraded")
    assert "database" in payload
    assert "ai_model" in payload
    assert payload["ai_model"]["available"] is True
    assert payload["ai_model"]["status"] == "local_ready"
