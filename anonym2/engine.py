"""
Core anonymization engine.

Detects PII -> replaces with tokens -> stores reversible mapping -> deanonymizes.
Enhanced v2: persistent sessions, document fingerprinting, token detection.
"""

from __future__ import annotations

import hashlib
import logging
import re
import uuid
from dataclasses import dataclass

from .recognizers import ALL_RECOGNIZERS, BaseRecognizer, PIIEntity

logger = logging.getLogger("anonym2")

# Pattern to detect previously anonymized tokens
TOKEN_PATTERN = re.compile(r"\[([A-Z_]+)_(\d{4})\]")


@dataclass
class AnonymizeResult:
    anonymized_text: str
    session_id: str
    entities_found: int
    entity_map: list[dict]
    original_fingerprint: str
    anonymized_fingerprint: str


class AnonymizationEngine:
    """Stateless PII detection + token replacement engine."""

    def __init__(self, recognizers: list[BaseRecognizer] | None = None) -> None:
        self._recognizers = recognizers if recognizers is not None else [cls() for cls in ALL_RECOGNIZERS]

    def anonymize(
        self,
        text: str,
        session_id: str | None = None,
        entity_types: list[str] | None = None,
    ) -> tuple[AnonymizeResult, dict[str, str]]:
        if not session_id:
            session_id = uuid.uuid4().hex[:16]

        original_fp = self._fingerprint(text)
        entities = self._detect(text, entity_types)
        entities = self._resolve_overlaps(entities)
        anonymized, mapping, entity_info = self._replace(text, entities)
        anonymized_fp = self._fingerprint(anonymized)

        result = AnonymizeResult(
            anonymized_text=anonymized,
            session_id=session_id,
            entities_found=len(entities),
            entity_map=entity_info,
            original_fingerprint=original_fp,
            anonymized_fingerprint=anonymized_fp,
        )
        return result, mapping

    @staticmethod
    def deanonymize(text: str, mapping: dict[str, str]) -> tuple[str, int]:
        count = 0
        result = text
        for token in sorted(mapping, key=len, reverse=True):
            if token in result:
                result = result.replace(token, mapping[token])
                count += 1
        return result, count

    @staticmethod
    def detect_tokens(text: str) -> list[dict]:
        """Detect anonymization tokens in text (e.g. [PERSON_0001])."""
        found = []
        for m in TOKEN_PATTERN.finditer(text):
            found.append({
                "token": m.group(0),
                "entity_type": m.group(1),
                "index": int(m.group(2)),
                "start": m.start(),
                "end": m.end(),
            })
        return found

    @staticmethod
    def _fingerprint(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]

    def _detect(self, text: str, entity_types: list[str] | None = None) -> list[PIIEntity]:
        all_entities: list[PIIEntity] = []
        for rec in self._recognizers:
            if entity_types and rec.entity_type and rec.entity_type not in entity_types:
                continue
            try:
                all_entities.extend(rec.recognize(text))
            except Exception:
                logger.exception("Recognizer %s failed", type(rec).__name__)
        return all_entities

    @staticmethod
    def _resolve_overlaps(entities: list[PIIEntity]) -> list[PIIEntity]:
        if not entities:
            return []
        entities.sort(key=lambda e: (-e.score, -(e.end - e.start)))
        accepted: list[PIIEntity] = []
        for ent in entities:
            if not any(ent.start < a.end and ent.end > a.start for a in accepted):
                accepted.append(ent)
        accepted.sort(key=lambda e: e.start)
        return accepted

    @staticmethod
    def _replace(text: str, entities: list[PIIEntity]) -> tuple[str, dict[str, str], list[dict]]:
        text_to_token: dict[str, str] = {}
        token_to_original: dict[str, str] = {}
        counters: dict[str, int] = {}
        info: list[dict] = []

        for ent in entities:
            if ent.text not in text_to_token:
                n = counters.get(ent.entity_type, 0) + 1
                counters[ent.entity_type] = n
                token = f"[{ent.entity_type}_{n:04d}]"
                text_to_token[ent.text] = token
                token_to_original[token] = ent.text

            info.append({
                "entity_type": ent.entity_type,
                "token": text_to_token[ent.text],
                "original_length": len(ent.text),
                "score": ent.score,
            })

        anonymized = text
        for ent in reversed(entities):
            token = text_to_token[ent.text]
            anonymized = anonymized[: ent.start] + token + anonymized[ent.end :]

        return anonymized, token_to_original, info
