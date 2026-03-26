"""Tests for the persistent mapping store."""

import os
import tempfile

import pytest
from anonym2.mapping_store import MappingStore


@pytest.fixture
def store(tmp_path):
    db_path = str(tmp_path / "test.db")
    os.environ["ANONYM2_ENCRYPTION_KEY"] = "test-key-for-testing-purposes-only"
    s = MappingStore(db_path=db_path)
    yield s


class TestMappingStore:
    def test_save_and_get(self, store):
        mapping = {"[PERSON_0001]": "Иванов", "[EMAIL_0001]": "test@mail.ru"}
        store.save_session(
            session_id="test123",
            mapping=mapping,
            original_fingerprint="fp_orig",
            anonymized_fingerprint="fp_anon",
            source_type="text",
            entities_found=2,
            entity_types=["PERSON", "EMAIL"],
        )

        session = store.get_session("test123")
        assert session is not None
        assert session["session_id"] == "test123"
        assert session["mapping"]["[PERSON_0001]"] == "Иванов"
        assert session["mapping"]["[EMAIL_0001]"] == "test@mail.ru"
        assert session["entities_found"] == 2

    def test_get_mapping(self, store):
        mapping = {"[INN_0001]": "7707083893"}
        store.save_session("s1", mapping, "fp1", "fp2")
        result = store.get_mapping("s1")
        assert result == mapping

    def test_find_by_fingerprint(self, store):
        store.save_session("s1", {"[A]": "B"}, "orig_fp", "anon_fp")
        results = store.find_by_fingerprint("orig_fp")
        assert len(results) >= 1
        assert results[0]["session_id"] == "s1"

        results = store.find_by_fingerprint("anon_fp")
        assert len(results) >= 1

    def test_list_sessions(self, store):
        store.save_session("s1", {}, "fp1", "fp2")
        store.save_session("s2", {}, "fp3", "fp4")
        sessions = store.list_sessions()
        assert len(sessions) == 2

    def test_count_sessions(self, store):
        assert store.count_sessions() == 0
        store.save_session("s1", {}, "fp1", "fp2")
        assert store.count_sessions() == 1

    def test_session_not_found(self, store):
        assert store.get_session("nonexistent") is None
        assert store.get_mapping("nonexistent") is None

    def test_encryption_works(self, store):
        mapping = {"[SECRET_0001]": "sensitive_data"}
        store.save_session("enc_test", mapping, "fp1", "fp2")

        # Directly read raw data — should be encrypted
        import sqlite3
        conn = sqlite3.connect(store._db_path)
        row = conn.execute("SELECT mapping_encrypted FROM sessions WHERE session_id = ?", ("enc_test",)).fetchone()
        conn.close()

        raw = row[0]
        assert b"sensitive_data" not in raw
        assert store.get_mapping("enc_test") == mapping
