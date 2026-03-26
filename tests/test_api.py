"""Integration tests for the API server."""

import os
import tempfile

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(autouse=True)
def setup_test_env(tmp_path):
    os.environ["ANONYM2_DATABASE_PATH"] = str(tmp_path / "test.db")
    os.environ["ANONYM2_ENCRYPTION_KEY"] = "test-key-for-api-tests"
    os.environ["ANONYM2_OPEN_BROWSER"] = "false"

    # Reset singletons
    from anonym2 import server
    server._engine = None
    server._store = None
    yield


@pytest.fixture
def client():
    from anonym2.server import app
    return TestClient(app)


class TestAnonymizeTextAPI:
    def test_anonymize_text(self, client):
        res = client.post("/api/anonymize/text", json={
            "text": "Иванов Иван, email: ivan@mail.ru"
        })
        assert res.status_code == 200
        data = res.json()
        assert data["session_id"]
        assert data["entities_found"] >= 1
        assert "ivan@mail.ru" not in data["anonymized_text"]

    def test_anonymize_empty_text(self, client):
        res = client.post("/api/anonymize/text", json={"text": ""})
        assert res.status_code == 422

    def test_anonymize_no_pii(self, client):
        res = client.post("/api/anonymize/text", json={
            "text": "Просто текст без данных."
        })
        assert res.status_code == 200
        data = res.json()
        assert data["entities_found"] == 0
        assert data["anonymized_text"] == "Просто текст без данных."


class TestDeanonymizeAPI:
    def test_deanonymize_with_session(self, client):
        # First anonymize
        res1 = client.post("/api/anonymize/text", json={
            "text": "Написать на test@example.com"
        })
        session_id = res1.json()["session_id"]
        anon_text = res1.json()["anonymized_text"]

        # Then deanonymize
        res2 = client.post("/api/deanonymize", json={
            "text": anon_text,
            "session_id": session_id,
        })
        assert res2.status_code == 200
        data = res2.json()
        assert "test@example.com" in data["text"]
        assert data["replacements_made"] >= 1

    def test_deanonymize_auto_detect(self, client):
        res1 = client.post("/api/anonymize/text", json={
            "text": "Email: user@domain.com для связи"
        })
        anon_text = res1.json()["anonymized_text"]

        res2 = client.post("/api/deanonymize", json={
            "text": anon_text,
        })
        assert res2.status_code == 200
        assert "user@domain.com" in res2.json()["text"]

    def test_deanonymize_not_found(self, client):
        res = client.post("/api/deanonymize", json={
            "text": "No tokens here",
            "session_id": "nonexistent",
        })
        assert res.status_code == 404


class TestDocumentAPI:
    def test_anonymize_txt_document(self, client):
        content = "Иванов Иван, email: ivan@mail.ru, тел. +79991234567"
        res = client.post(
            "/api/anonymize/document",
            files={"file": ("test.txt", content.encode("utf-8"), "text/plain")},
        )
        assert res.status_code == 200
        assert "X-Session-Id" in res.headers
        assert int(res.headers["X-Entities-Found"]) >= 1
        body = res.content.decode("utf-8")
        assert "ivan@mail.ru" not in body

    def test_unsupported_file_type(self, client):
        res = client.post(
            "/api/anonymize/document",
            files={"file": ("test.mp3", b"data", "audio/mpeg")},
        )
        assert res.status_code == 400


class TestDetectTokensAPI:
    def test_detect_tokens(self, client):
        res = client.post("/api/detect-tokens", json={
            "text": "Клиент [PERSON_0001] с ИНН [INN_0001]"
        })
        assert res.status_code == 200
        data = res.json()
        assert data["tokens_found"] == 2


class TestSessionsAPI:
    def test_list_sessions(self, client):
        # Create a session
        client.post("/api/anonymize/text", json={"text": "test@mail.ru"})

        res = client.get("/api/sessions")
        assert res.status_code == 200
        data = res.json()
        assert data["total"] >= 1
        assert len(data["sessions"]) >= 1

    def test_get_session(self, client):
        res1 = client.post("/api/anonymize/text", json={"text": "test@mail.ru"})
        sid = res1.json()["session_id"]

        res2 = client.get(f"/api/sessions/{sid}")
        assert res2.status_code == 200
        data = res2.json()
        assert data["session_id"] == sid
        assert "[EMAIL_0001]" in data["mapping"]

    def test_get_mapping_csv(self, client):
        res1 = client.post("/api/anonymize/text", json={"text": "test@mail.ru"})
        sid = res1.json()["session_id"]

        res2 = client.get(f"/api/sessions/{sid}/mapping?format=csv")
        assert res2.status_code == 200
        assert "token,original_value" in res2.text


class TestHealthAPI:
    def test_health(self, client):
        res = client.get("/api/health")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "ok"
        assert data["version"] == "2.0.0"
