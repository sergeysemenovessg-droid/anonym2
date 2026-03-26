"""Tests for PII recognizers."""

import pytest
from anonym2.recognizers import (
    CardNumberRecognizer,
    DateOfBirthRecognizer,
    EmailRecognizer,
    INNRecognizer,
    NatashaNERRecognizer,
    OGRNRecognizer,
    PassportRecognizer,
    PhoneRecognizer,
    SNILSRecognizer,
)


class TestEmailRecognizer:
    def setup_method(self):
        self.rec = EmailRecognizer()

    def test_basic_email(self):
        results = self.rec.recognize("Написать на test@example.com")
        assert len(results) == 1
        assert results[0].text == "test@example.com"
        assert results[0].entity_type == "EMAIL"

    def test_multiple_emails(self):
        results = self.rec.recognize("a@b.com и c@d.ru")
        assert len(results) == 2

    def test_no_email(self):
        results = self.rec.recognize("Нет почты тут")
        assert len(results) == 0


class TestPhoneRecognizer:
    def setup_method(self):
        self.rec = PhoneRecognizer()

    def test_plus7_format(self):
        results = self.rec.recognize("+7(999)123-45-67")
        assert len(results) == 1
        assert results[0].entity_type == "PHONE"

    def test_eight_format(self):
        results = self.rec.recognize("89991234567")
        assert len(results) == 1

    def test_no_phone(self):
        results = self.rec.recognize("123456")
        assert len(results) == 0


class TestINNRecognizer:
    def setup_method(self):
        self.rec = INNRecognizer()

    def test_valid_inn10(self):
        results = self.rec.recognize("ИНН 7707083893")
        assert len(results) == 1
        assert results[0].text == "7707083893"

    def test_valid_inn12(self):
        results = self.rec.recognize("ИНН 500100732259")
        assert len(results) == 1

    def test_invalid_inn(self):
        results = self.rec.recognize("1234567890")
        assert len(results) == 0


class TestSNILSRecognizer:
    def setup_method(self):
        self.rec = SNILSRecognizer()

    def test_valid_snils(self):
        results = self.rec.recognize("СНИЛС 112-233-445 95")
        assert len(results) == 1
        assert results[0].entity_type == "SNILS"


class TestPassportRecognizer:
    def setup_method(self):
        self.rec = PassportRecognizer()

    def test_with_context(self):
        results = self.rec.recognize("Паспорт серия 45 08 123456")
        assert len(results) >= 1
        assert results[0].score >= 0.9

    def test_without_context(self):
        results = self.rec.recognize("Номер 45 08 123456")
        assert len(results) >= 1
        assert results[0].score <= 0.5


class TestCardNumberRecognizer:
    def setup_method(self):
        self.rec = CardNumberRecognizer()

    def test_valid_card(self):
        results = self.rec.recognize("Карта 4532015112830366")
        assert len(results) == 1
        assert results[0].entity_type == "CARD_NUMBER"

    def test_invalid_card(self):
        results = self.rec.recognize("Номер 1234567890123456")
        assert len(results) == 0


class TestOGRNRecognizer:
    def setup_method(self):
        self.rec = OGRNRecognizer()

    def test_valid_ogrn(self):
        results = self.rec.recognize("ОГРН 1027700132195")
        assert len(results) == 1

    def test_no_context(self):
        results = self.rec.recognize("1027700132195")
        assert len(results) == 0


class TestDateOfBirthRecognizer:
    def setup_method(self):
        self.rec = DateOfBirthRecognizer()

    def test_with_context(self):
        results = self.rec.recognize("Дата рождения: 15.03.1990")
        assert len(results) == 1
        assert results[0].entity_type == "DATE_OF_BIRTH"

    def test_no_context(self):
        results = self.rec.recognize("Дата: 15.03.1990")
        assert len(results) == 0


class TestNatashaNER:
    def setup_method(self):
        self.rec = NatashaNERRecognizer()

    def test_person(self):
        results = self.rec.recognize("Иванов Иван Иванович подписал договор.")
        persons = [r for r in results if r.entity_type == "PERSON"]
        assert len(persons) >= 1

    def test_organization(self):
        results = self.rec.recognize("Представитель Сбербанка России сообщил о новых условиях.")
        orgs = [r for r in results if r.entity_type == "ORGANIZATION"]
        assert len(orgs) >= 1
