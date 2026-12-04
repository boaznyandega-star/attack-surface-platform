from fastapi.testclient import TestClient
from app.api import app

client = TestClient(app)


def test_health_and_root():
    assert client.get("/").status_code == 200
    assert client.get("/health").json() == {"status": "healthy"}
