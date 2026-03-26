"""Pydantic models for API request/response."""

from __future__ import annotations

from datetime import datetime
from pydantic import BaseModel, Field


# --- Anonymization ---

class AnonymizeTextRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=500_000, description="Text to anonymize")
    entity_types: list[str] | None = Field(None, description="Specific entity types (None = all)")


class EntityInfo(BaseModel):
    entity_type: str
    token: str
    original_length: int
    score: float


class AnonymizeTextResponse(BaseModel):
    anonymized_text: str
    session_id: str
    entities_found: int
    entities: list[EntityInfo]
    original_fingerprint: str
    anonymized_fingerprint: str


# --- Deanonymization ---

class DeanonymizeRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=500_000)
    session_id: str | None = Field(None, description="Session ID (if known)")


class DeanonymizeResponse(BaseModel):
    text: str
    session_id: str
    replacements_made: int


# --- Document anonymization ---

class DocumentAnonymizeResponse(BaseModel):
    session_id: str
    original_filename: str
    output_filename: str
    entities_found: int
    entities: list[EntityInfo]
    original_fingerprint: str
    anonymized_fingerprint: str


# --- Session ---

class SessionSummary(BaseModel):
    session_id: str
    source_type: str
    source_name: str
    entities_found: int
    entity_types: list[str]
    created_at: str


class SessionDetail(BaseModel):
    session_id: str
    source_type: str
    source_name: str
    entities_found: int
    entity_types: list[str]
    original_fingerprint: str
    anonymized_fingerprint: str
    mapping: dict[str, str]
    created_at: str
    updated_at: str


class SessionListResponse(BaseModel):
    sessions: list[SessionSummary]
    total: int


# --- Token detection ---

class DetectedToken(BaseModel):
    token: str
    entity_type: str
    index: int
    start: int
    end: int


class DetectTokensRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=500_000)


class DetectTokensResponse(BaseModel):
    tokens_found: int
    tokens: list[DetectedToken]
    matching_sessions: list[SessionSummary]


# --- Health ---

class HealthResponse(BaseModel):
    status: str
    version: str
    total_sessions: int
    uptime_seconds: float
