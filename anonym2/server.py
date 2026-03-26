"""
FastAPI server for Anonym2.

Provides REST API + serves static frontend.
"""

from __future__ import annotations

import logging
import time
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from . import __version__
from .config import settings
from .documents import extract_text, rebuild_document
from .engine import AnonymizationEngine
from .mapping_store import MappingStore
from .schemas import (
    AnonymizeTextRequest,
    AnonymizeTextResponse,
    DeanonymizeRequest,
    DeanonymizeResponse,
    DetectedToken,
    DetectTokensRequest,
    DetectTokensResponse,
    DocumentAnonymizeResponse,
    EntityInfo,
    HealthResponse,
    SessionDetail,
    SessionListResponse,
    SessionSummary,
)

logger = logging.getLogger("anonym2")

START_TIME = time.time()
STATIC_DIR = Path(__file__).parent / "static"

app = FastAPI(
    title="Anonym2",
    description="PII Anonymization & Deanonymization for Text and Documents",
    version=__version__,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.get_cors_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Lazy-init singletons
_engine: AnonymizationEngine | None = None
_store: MappingStore | None = None


def get_engine() -> AnonymizationEngine:
    global _engine
    if _engine is None:
        _engine = AnonymizationEngine()
    return _engine


def get_store() -> MappingStore:
    global _store
    if _store is None:
        _store = MappingStore()
    return _store


# ---------------------------------------------------------------------------
# API: Anonymization
# ---------------------------------------------------------------------------

@app.post("/api/anonymize/text", response_model=AnonymizeTextResponse)
def anonymize_text(req: AnonymizeTextRequest):
    engine = get_engine()
    store = get_store()

    result, mapping = engine.anonymize(req.text, entity_types=req.entity_types)

    entity_types_list = list({e["entity_type"] for e in result.entity_map})
    store.save_session(
        session_id=result.session_id,
        mapping=mapping,
        original_fingerprint=result.original_fingerprint,
        anonymized_fingerprint=result.anonymized_fingerprint,
        source_type="text",
        entities_found=result.entities_found,
        entity_types=entity_types_list,
    )

    return AnonymizeTextResponse(
        anonymized_text=result.anonymized_text,
        session_id=result.session_id,
        entities_found=result.entities_found,
        entities=[EntityInfo(**e) for e in result.entity_map],
        original_fingerprint=result.original_fingerprint,
        anonymized_fingerprint=result.anonymized_fingerprint,
    )


@app.post("/api/anonymize/document")
async def anonymize_document(file: UploadFile = File(...)):
    engine = get_engine()
    store = get_store()

    if not file.filename:
        raise HTTPException(400, "No filename provided")

    file_bytes = await file.read()
    if len(file_bytes) > settings.max_upload_bytes:
        raise HTTPException(413, f"File too large. Max: {settings.max_upload_bytes // (1024*1024)} MB")

    try:
        text = extract_text(file_bytes, file.filename)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except Exception as e:
        logger.exception("Failed to extract text from %s", file.filename)
        raise HTTPException(422, f"Failed to parse document: {e}")

    if not text.strip():
        raise HTTPException(422, "No text found in document")

    result, mapping = engine.anonymize(text)

    try:
        output_bytes, output_filename = rebuild_document(file_bytes, file.filename, text, result.anonymized_text)
    except Exception:
        logger.exception("Failed to rebuild document, falling back to TXT")
        output_bytes = result.anonymized_text.encode("utf-8")
        output_filename = Path(file.filename).stem + "_anonymized.txt"

    entity_types_list = list({e["entity_type"] for e in result.entity_map})
    store.save_session(
        session_id=result.session_id,
        mapping=mapping,
        original_fingerprint=result.original_fingerprint,
        anonymized_fingerprint=result.anonymized_fingerprint,
        source_type="document",
        source_name=file.filename,
        entities_found=result.entities_found,
        entity_types=entity_types_list,
    )

    # Return JSON with session info + base64 file or direct download
    # We'll return metadata as headers and file as body
    headers = {
        "X-Session-Id": result.session_id,
        "X-Entities-Found": str(result.entities_found),
        "X-Original-Fingerprint": result.original_fingerprint,
        "X-Anonymized-Fingerprint": result.anonymized_fingerprint,
        "X-Entity-Types": ",".join(entity_types_list),
        "Content-Disposition": f'attachment; filename="{output_filename}"',
        "Access-Control-Expose-Headers": "X-Session-Id, X-Entities-Found, X-Original-Fingerprint, X-Anonymized-Fingerprint, X-Entity-Types, Content-Disposition",
    }

    content_type = "application/octet-stream"
    if output_filename.endswith(".docx"):
        content_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    elif output_filename.endswith(".xlsx"):
        content_type = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    elif output_filename.endswith(".txt"):
        content_type = "text/plain; charset=utf-8"

    return Response(content=output_bytes, media_type=content_type, headers=headers)


# ---------------------------------------------------------------------------
# API: Deanonymization
# ---------------------------------------------------------------------------

@app.post("/api/deanonymize", response_model=DeanonymizeResponse)
def deanonymize(req: DeanonymizeRequest):
    engine = get_engine()
    store = get_store()

    # Strategy 1: session_id provided
    if req.session_id:
        mapping = store.get_mapping(req.session_id)
        if not mapping:
            raise HTTPException(404, f"Session {req.session_id} not found")
        text, count = engine.deanonymize(req.text, mapping)
        return DeanonymizeResponse(text=text, session_id=req.session_id, replacements_made=count)

    # Strategy 2: detect tokens and find matching session by fingerprint
    fingerprint = engine._fingerprint(req.text)
    sessions = store.find_by_fingerprint(fingerprint)
    if sessions:
        session = sessions[0]
        mapping = session["mapping"]
        text, count = engine.deanonymize(req.text, mapping)
        return DeanonymizeResponse(text=text, session_id=session["session_id"], replacements_made=count)

    # Strategy 3: detect tokens and try all recent sessions
    detected = engine.detect_tokens(req.text)
    if detected:
        token_set = {t["token"] for t in detected}
        recent = store.list_sessions(limit=100)
        for s in recent:
            full = store.get_session(s["session_id"])
            if full and "mapping" in full:
                mapping_tokens = set(full["mapping"].keys())
                if token_set & mapping_tokens:
                    text, count = engine.deanonymize(req.text, full["mapping"])
                    return DeanonymizeResponse(text=text, session_id=full["session_id"], replacements_made=count)

    raise HTTPException(404, "Could not find matching anonymization session. Provide session_id.")


@app.post("/api/deanonymize/document")
async def deanonymize_document(file: UploadFile = File(...), session_id: str | None = None):
    engine = get_engine()
    store = get_store()

    if not file.filename:
        raise HTTPException(400, "No filename provided")

    file_bytes = await file.read()

    try:
        text = extract_text(file_bytes, file.filename)
    except (ValueError, Exception) as e:
        raise HTTPException(422, f"Failed to parse document: {e}")

    # Find the session
    found_session_id = session_id
    mapping = None

    if session_id:
        mapping = store.get_mapping(session_id)

    if not mapping:
        fingerprint = engine._fingerprint(text)
        sessions = store.find_by_fingerprint(fingerprint)
        if sessions:
            mapping = sessions[0]["mapping"]
            found_session_id = sessions[0]["session_id"]

    if not mapping:
        detected = engine.detect_tokens(text)
        if detected:
            token_set = {t["token"] for t in detected}
            recent = store.list_sessions(limit=100)
            for s in recent:
                full = store.get_session(s["session_id"])
                if full and "mapping" in full:
                    if token_set & set(full["mapping"].keys()):
                        mapping = full["mapping"]
                        found_session_id = full["session_id"]
                        break

    if not mapping:
        raise HTTPException(404, "Could not find matching anonymization session")

    deanonymized_text, count = engine.deanonymize(text, mapping)

    try:
        output_bytes, output_filename = rebuild_document(file_bytes, file.filename, text, deanonymized_text)
        output_filename = output_filename.replace("_anonymized", "_deanonymized")
    except Exception:
        output_bytes = deanonymized_text.encode("utf-8")
        output_filename = Path(file.filename).stem + "_deanonymized.txt"

    headers = {
        "X-Session-Id": found_session_id or "",
        "X-Replacements-Made": str(count),
        "Content-Disposition": f'attachment; filename="{output_filename}"',
        "Access-Control-Expose-Headers": "X-Session-Id, X-Replacements-Made, Content-Disposition",
    }

    return Response(content=output_bytes, media_type="application/octet-stream", headers=headers)


# ---------------------------------------------------------------------------
# API: Token detection
# ---------------------------------------------------------------------------

@app.post("/api/detect-tokens", response_model=DetectTokensResponse)
def detect_tokens(req: DetectTokensRequest):
    engine = get_engine()
    store = get_store()

    detected = engine.detect_tokens(req.text)
    matching_sessions: list[SessionSummary] = []

    if detected:
        fingerprint = engine._fingerprint(req.text)
        sessions = store.find_by_fingerprint(fingerprint)
        matching_sessions = [
            SessionSummary(
                session_id=s["session_id"],
                source_type=s["source_type"],
                source_name=s.get("source_name", ""),
                entities_found=s["entities_found"],
                entity_types=s.get("entity_types", []),
                created_at=s["created_at"],
            )
            for s in sessions
        ]

    return DetectTokensResponse(
        tokens_found=len(detected),
        tokens=[DetectedToken(**t) for t in detected],
        matching_sessions=matching_sessions,
    )


# ---------------------------------------------------------------------------
# API: Sessions
# ---------------------------------------------------------------------------

@app.get("/api/sessions", response_model=SessionListResponse)
def list_sessions(limit: int = 50, offset: int = 0):
    store = get_store()
    sessions = store.list_sessions(limit=limit, offset=offset)
    total = store.count_sessions()
    return SessionListResponse(
        sessions=[
            SessionSummary(
                session_id=s["session_id"],
                source_type=s["source_type"],
                source_name=s.get("source_name", ""),
                entities_found=s["entities_found"],
                entity_types=s.get("entity_types", []),
                created_at=s["created_at"],
            )
            for s in sessions
        ],
        total=total,
    )


@app.get("/api/sessions/{session_id}", response_model=SessionDetail)
def get_session(session_id: str):
    store = get_store()
    session = store.get_session(session_id)
    if not session:
        raise HTTPException(404, "Session not found")
    return SessionDetail(
        session_id=session["session_id"],
        source_type=session["source_type"],
        source_name=session.get("source_name", ""),
        entities_found=session["entities_found"],
        entity_types=session.get("entity_types", []),
        original_fingerprint=session["original_fingerprint"],
        anonymized_fingerprint=session["anonymized_fingerprint"],
        mapping=session["mapping"],
        created_at=session["created_at"],
        updated_at=session["updated_at"],
    )


@app.get("/api/sessions/{session_id}/mapping")
def get_session_mapping(session_id: str, format: str = "json"):
    store = get_store()
    mapping = store.get_mapping(session_id)
    if not mapping:
        raise HTTPException(404, "Session not found")

    if format == "csv":
        lines = ["token,original_value"]
        for token, value in mapping.items():
            escaped = value.replace('"', '""')
            lines.append(f'{token},"{escaped}"')
        return Response(
            content="\n".join(lines),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="mapping_{session_id}.csv"'},
        )

    return mapping


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------

@app.get("/api/health", response_model=HealthResponse)
def health():
    store = get_store()
    return HealthResponse(
        status="ok",
        version=__version__,
        total_sessions=store.count_sessions(),
        uptime_seconds=round(time.time() - START_TIME, 1),
    )


# ---------------------------------------------------------------------------
# Static files + SPA fallback
# ---------------------------------------------------------------------------

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

@app.get("/")
def index():
    html_file = STATIC_DIR / "index.html"
    if html_file.exists():
        return FileResponse(str(html_file))
    return JSONResponse({"message": "Anonym2 API is running", "docs": "/docs"})
