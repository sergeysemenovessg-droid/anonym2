"""
PII Recognizers for Russian personal data.

Detects: persons (NER), organizations (NER), addresses (NER),
INN, SNILS, passport, phone, email, card numbers, OGRN, dates of birth.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import ClassVar

from natasha import (
    Doc,
    MorphVocab,
    NewsEmbedding,
    NewsMorphTagger,
    NewsNERTagger,
    Segmenter,
)


@dataclass
class PIIEntity:
    entity_type: str
    start: int
    end: int
    text: str
    score: float = 0.85


class BaseRecognizer:
    entity_type: ClassVar[str] = ""

    def recognize(self, text: str) -> list[PIIEntity]:
        raise NotImplementedError


# ---------------------------------------------------------------------------
# Natasha NER (persons, orgs, locations)
# ---------------------------------------------------------------------------

class NatashaNERRecognizer(BaseRecognizer):
    _TYPE_MAP = {"PER": "PERSON", "ORG": "ORGANIZATION", "LOC": "ADDRESS"}

    def __init__(self) -> None:
        self.segmenter = Segmenter()
        self.morph_vocab = MorphVocab()
        self.emb = NewsEmbedding()
        self.morph_tagger = NewsMorphTagger(self.emb)
        self.ner_tagger = NewsNERTagger(self.emb)

    def recognize(self, text: str) -> list[PIIEntity]:
        results = self._run_ner(text, score=0.85)
        seen_spans = {(e.start, e.end) for e in results}

        title_text = text.title()
        if title_text != text:
            for ent in self._run_ner(title_text, score=0.70):
                if (ent.start, ent.end) not in seen_spans:
                    ent.text = text[ent.start : ent.end]
                    results.append(ent)
                    seen_spans.add((ent.start, ent.end))
        return results

    def _run_ner(self, text: str, score: float) -> list[PIIEntity]:
        doc = Doc(text)
        doc.segment(self.segmenter)
        doc.tag_morph(self.morph_tagger)
        doc.tag_ner(self.ner_tagger)
        for span in doc.spans:
            span.normalize(self.morph_vocab)

        results: list[PIIEntity] = []
        for span in doc.spans:
            mapped = self._TYPE_MAP.get(span.type)
            if mapped:
                results.append(
                    PIIEntity(entity_type=mapped, start=span.start, end=span.stop, text=span.text, score=score)
                )
        return results


# ---------------------------------------------------------------------------
# INN (10 or 12 digits with checksum)
# ---------------------------------------------------------------------------

class INNRecognizer(BaseRecognizer):
    entity_type = "INN"
    _pattern = re.compile(r"\b(\d{12}|\d{10})\b")

    def recognize(self, text: str) -> list[PIIEntity]:
        results: list[PIIEntity] = []
        for m in self._pattern.finditer(text):
            val = m.group()
            if self._valid(val):
                results.append(PIIEntity("INN", m.start(), m.end(), val, 0.95))
        return results

    @staticmethod
    def _valid(inn: str) -> bool:
        if len(inn) == 10:
            c = [2, 4, 10, 3, 5, 9, 4, 6, 8]
            return sum(int(inn[i]) * c[i] for i in range(9)) % 11 % 10 == int(inn[9])
        if len(inn) == 12:
            c1 = [7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
            c2 = [3, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8]
            d1 = sum(int(inn[i]) * c1[i] for i in range(10)) % 11 % 10
            d2 = sum(int(inn[i]) * c2[i] for i in range(11)) % 11 % 10
            return d1 == int(inn[10]) and d2 == int(inn[11])
        return False


# ---------------------------------------------------------------------------
# SNILS (XXX-XXX-XXX XX)
# ---------------------------------------------------------------------------

class SNILSRecognizer(BaseRecognizer):
    entity_type = "SNILS"
    _pattern = re.compile(r"\b(\d{3}[-\s]?\d{3}[-\s]?\d{3}[-\s]?\d{2})\b")

    def recognize(self, text: str) -> list[PIIEntity]:
        results: list[PIIEntity] = []
        for m in self._pattern.finditer(text):
            val = m.group()
            if self._valid(val):
                results.append(PIIEntity("SNILS", m.start(), m.end(), val, 0.90))
        return results

    @staticmethod
    def _valid(snils: str) -> bool:
        digits = re.sub(r"\D", "", snils)
        if len(digits) != 11:
            return False
        num = int(digits[:9])
        if num <= 1001998:
            return True
        total = sum(int(digits[i]) * (9 - i) for i in range(9))
        if total < 100:
            control = total
        elif total in (100, 101):
            control = 0
        else:
            control = total % 101
            if control == 100:
                control = 0
        return control == int(digits[9:11])


# ---------------------------------------------------------------------------
# Russian Passport (XX XX XXXXXX)
# ---------------------------------------------------------------------------

class PassportRecognizer(BaseRecognizer):
    entity_type = "PASSPORT"
    _pattern = re.compile(r"\b(\d{2}\s?\d{2}\s?\d{6})\b")
    _context = re.compile(r"(паспорт|серия|номер паспорта|документ|удостоверени)", re.IGNORECASE)

    def recognize(self, text: str) -> list[PIIEntity]:
        has_context = bool(self._context.search(text))
        results: list[PIIEntity] = []
        for m in self._pattern.finditer(text):
            val = m.group()
            digits = re.sub(r"\D", "", val)
            if len(digits) == 10:
                score = 0.90 if has_context else 0.50
                results.append(PIIEntity("PASSPORT", m.start(), m.end(), val, score))
        return results


# ---------------------------------------------------------------------------
# Russian Phone
# ---------------------------------------------------------------------------

class PhoneRecognizer(BaseRecognizer):
    entity_type = "PHONE"
    _patterns = [
        re.compile(r"(?:\+7|8)\s?\(?\d{3}\)?\s?[-\s]?\d{3}[-\s]?\d{2}[-\s]?\d{2}"),
        re.compile(r"(?:\+7|8)\d{10}"),
    ]

    def recognize(self, text: str) -> list[PIIEntity]:
        results: list[PIIEntity] = []
        seen: set[tuple[int, int]] = set()
        for pat in self._patterns:
            for m in pat.finditer(text):
                span = (m.start(), m.end())
                if span not in seen:
                    seen.add(span)
                    results.append(PIIEntity("PHONE", m.start(), m.end(), m.group(), 0.92))
        return results


# ---------------------------------------------------------------------------
# Email
# ---------------------------------------------------------------------------

class EmailRecognizer(BaseRecognizer):
    entity_type = "EMAIL"
    _pattern = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")

    def recognize(self, text: str) -> list[PIIEntity]:
        return [PIIEntity("EMAIL", m.start(), m.end(), m.group(), 0.97) for m in self._pattern.finditer(text)]


# ---------------------------------------------------------------------------
# Bank Card Number (Luhn)
# ---------------------------------------------------------------------------

class CardNumberRecognizer(BaseRecognizer):
    entity_type = "CARD_NUMBER"
    _pattern = re.compile(r"\b(\d{4}[\s\-]?\d{4}[\s\-]?\d{4}[\s\-]?\d{4})\b")

    def recognize(self, text: str) -> list[PIIEntity]:
        results: list[PIIEntity] = []
        for m in self._pattern.finditer(text):
            val = m.group()
            if self._luhn(val):
                results.append(PIIEntity("CARD_NUMBER", m.start(), m.end(), val, 0.95))
        return results

    @staticmethod
    def _luhn(number: str) -> bool:
        digits = [int(d) for d in re.sub(r"\D", "", number)]
        if len(digits) != 16:
            return False
        odd = digits[-1::-2]
        even = digits[-2::-2]
        total = sum(odd) + sum(sum(divmod(d * 2, 10)) for d in even)
        return total % 10 == 0


# ---------------------------------------------------------------------------
# OGRN (13 or 15 digits)
# ---------------------------------------------------------------------------

class OGRNRecognizer(BaseRecognizer):
    entity_type = "OGRN"
    _pattern = re.compile(r"\b(\d{13}|\d{15})\b")
    _context = re.compile(r"(ОГРН|огрн|ogrn)", re.IGNORECASE)

    def recognize(self, text: str) -> list[PIIEntity]:
        if not self._context.search(text):
            return []
        results: list[PIIEntity] = []
        for m in self._pattern.finditer(text):
            val = m.group()
            if self._valid(val):
                results.append(PIIEntity("OGRN", m.start(), m.end(), val, 0.90))
        return results

    @staticmethod
    def _valid(ogrn: str) -> bool:
        if len(ogrn) == 13:
            return int(ogrn[:12]) % 11 % 10 == int(ogrn[12])
        if len(ogrn) == 15:
            return int(ogrn[:14]) % 13 % 10 == int(ogrn[14])
        return False


# ---------------------------------------------------------------------------
# Date of Birth
# ---------------------------------------------------------------------------

class DateOfBirthRecognizer(BaseRecognizer):
    entity_type = "DATE_OF_BIRTH"
    _pattern = re.compile(
        r"\b(\d{1,2}[.\-/]\d{1,2}[.\-/]\d{2,4})\b"
    )
    _context = re.compile(
        r"(дата рождения|д\.?\s?р\.?|род\.|рожд|born|birth|дату рождения|"
        r"г\.?\s?р\.?|года рождения|год рождения)",
        re.IGNORECASE,
    )

    def recognize(self, text: str) -> list[PIIEntity]:
        if not self._context.search(text):
            return []
        results: list[PIIEntity] = []
        for m in self._pattern.finditer(text):
            results.append(PIIEntity("DATE_OF_BIRTH", m.start(), m.end(), m.group(), 0.85))
        return results


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

ALL_RECOGNIZERS: list[type[BaseRecognizer]] = [
    NatashaNERRecognizer,
    INNRecognizer,
    SNILSRecognizer,
    PassportRecognizer,
    PhoneRecognizer,
    EmailRecognizer,
    CardNumberRecognizer,
    OGRNRecognizer,
    DateOfBirthRecognizer,
]
