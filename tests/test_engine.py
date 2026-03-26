"""Tests for the anonymization engine."""

import pytest
from anonym2.engine import AnonymizationEngine


@pytest.fixture
def engine():
    return AnonymizationEngine()


class TestAnonymize:
    def test_anonymize_person(self, engine):
        text = "Иванов Иван Иванович работает в компании."
        result, mapping = engine.anonymize(text)
        assert "[PERSON_" in result.anonymized_text
        assert result.entities_found >= 1
        assert len(mapping) >= 1

    def test_anonymize_email(self, engine):
        text = "Написать на email test@example.com для связи."
        result, mapping = engine.anonymize(text)
        assert "test@example.com" not in result.anonymized_text
        assert "[EMAIL_0001]" in result.anonymized_text
        assert mapping["[EMAIL_0001]"] == "test@example.com"

    def test_anonymize_phone(self, engine):
        text = "Позвонить по номеру +7(999)123-45-67."
        result, mapping = engine.anonymize(text)
        assert "+7(999)123-45-67" not in result.anonymized_text
        assert "[PHONE_0001]" in result.anonymized_text

    def test_anonymize_inn(self, engine):
        text = "ИНН компании 7707083893 зарегистрирован."
        result, mapping = engine.anonymize(text)
        assert "7707083893" not in result.anonymized_text
        assert "[INN_0001]" in result.anonymized_text

    def test_anonymize_multiple_entities(self, engine):
        text = "Иванов Иван, email: ivan@mail.ru, тел. +79991234567"
        result, mapping = engine.anonymize(text)
        assert result.entities_found >= 2
        assert len(mapping) >= 2

    def test_anonymize_empty_text(self, engine):
        text = "Просто текст без персональных данных."
        result, mapping = engine.anonymize(text)
        assert result.entities_found == 0
        assert len(mapping) == 0
        assert result.anonymized_text == text

    def test_session_id_generated(self, engine):
        result, _ = engine.anonymize("test@example.com")
        assert result.session_id
        assert len(result.session_id) == 16

    def test_custom_session_id(self, engine):
        result, _ = engine.anonymize("test@example.com", session_id="custom123")
        assert result.session_id == "custom123"

    def test_fingerprints_generated(self, engine):
        result, _ = engine.anonymize("test@example.com")
        assert result.original_fingerprint
        assert result.anonymized_fingerprint
        assert result.original_fingerprint != result.anonymized_fingerprint


class TestDeanonymize:
    def test_deanonymize_basic(self, engine):
        mapping = {"[EMAIL_0001]": "test@example.com", "[PERSON_0001]": "Иванов"}
        text = "Письмо от [PERSON_0001] на [EMAIL_0001]."
        result, count = engine.deanonymize(text, mapping)
        assert result == "Письмо от Иванов на test@example.com."
        assert count == 2

    def test_deanonymize_empty_mapping(self, engine):
        text = "No tokens here."
        result, count = engine.deanonymize(text, {})
        assert result == text
        assert count == 0

    def test_roundtrip(self, engine):
        original = "Написать Иванову на ivan@mail.ru по телефону +79991234567."
        result, mapping = engine.anonymize(original)
        restored, count = engine.deanonymize(result.anonymized_text, mapping)
        assert restored == original
        assert count == len(mapping)


class TestDetectTokens:
    def test_detect_tokens(self, engine):
        text = "Клиент [PERSON_0001] из [ORGANIZATION_0001] с ИНН [INN_0001]."
        tokens = engine.detect_tokens(text)
        assert len(tokens) == 3
        assert tokens[0]["entity_type"] == "PERSON"
        assert tokens[1]["entity_type"] == "ORGANIZATION"
        assert tokens[2]["entity_type"] == "INN"

    def test_detect_no_tokens(self, engine):
        text = "Обычный текст без токенов."
        tokens = engine.detect_tokens(text)
        assert len(tokens) == 0
