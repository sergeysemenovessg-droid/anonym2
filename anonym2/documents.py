"""
Document processing module.

Extracts text from DOCX, PDF, XLSX, TXT files.
Rebuilds anonymized documents preserving original format.
"""

from __future__ import annotations

import io
import logging
from pathlib import Path

logger = logging.getLogger("anonym2")


def extract_text(file_bytes: bytes, filename: str) -> str:
    """Extract plain text from a document based on file extension."""
    ext = Path(filename).suffix.lower()
    extractors = {
        ".txt": _extract_txt,
        ".docx": _extract_docx,
        ".pdf": _extract_pdf,
        ".xlsx": _extract_xlsx,
    }
    extractor = extractors.get(ext)
    if not extractor:
        raise ValueError(f"Unsupported file type: {ext}. Supported: {', '.join(extractors)}")
    return extractor(file_bytes)


def rebuild_document(
    original_bytes: bytes,
    filename: str,
    original_text: str,
    anonymized_text: str,
) -> tuple[bytes, str]:
    """Rebuild document with anonymized text, preserving format where possible.

    Returns (file_bytes, output_filename).
    """
    ext = Path(filename).suffix.lower()
    stem = Path(filename).stem

    if ext == ".docx":
        return _rebuild_docx(original_bytes, original_text, anonymized_text), f"{stem}_anonymized.docx"
    elif ext == ".pdf":
        # PDF rebuild is complex — output as TXT with note
        return anonymized_text.encode("utf-8"), f"{stem}_anonymized.txt"
    elif ext == ".xlsx":
        return _rebuild_xlsx(original_bytes, original_text, anonymized_text), f"{stem}_anonymized.xlsx"
    else:
        return anonymized_text.encode("utf-8"), f"{stem}_anonymized.txt"


# ---------------------------------------------------------------------------
# TXT
# ---------------------------------------------------------------------------

def _extract_txt(file_bytes: bytes) -> str:
    for encoding in ("utf-8", "cp1251", "latin-1"):
        try:
            return file_bytes.decode(encoding)
        except (UnicodeDecodeError, ValueError):
            continue
    return file_bytes.decode("utf-8", errors="replace")


# ---------------------------------------------------------------------------
# DOCX
# ---------------------------------------------------------------------------

def _extract_docx(file_bytes: bytes) -> str:
    from docx import Document

    doc = Document(io.BytesIO(file_bytes))
    parts: list[str] = []
    for para in doc.paragraphs:
        parts.append(para.text)
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                parts.append(cell.text)
    return "\n".join(parts)


def _rebuild_docx(original_bytes: bytes, original_text: str, anonymized_text: str) -> bytes:
    from docx import Document

    doc = Document(io.BytesIO(original_bytes))

    replacements = _build_replacement_map(original_text, anonymized_text)

    for para in doc.paragraphs:
        _replace_in_paragraph(para, replacements)
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                for para in cell.paragraphs:
                    _replace_in_paragraph(para, replacements)

    buf = io.BytesIO()
    doc.save(buf)
    return buf.getvalue()


def _replace_in_paragraph(para, replacements: dict[str, str]) -> None:
    """Replace text in a paragraph while preserving formatting."""
    full_text = para.text
    new_text = full_text
    for orig, anon in replacements.items():
        new_text = new_text.replace(orig, anon)

    if new_text != full_text:
        # Clear all runs and set new text on first run
        if para.runs:
            first_run = para.runs[0]
            first_run.text = new_text
            for run in para.runs[1:]:
                run.text = ""
        elif new_text:
            para.text = new_text


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------

def _extract_pdf(file_bytes: bytes) -> str:
    import fitz  # PyMuPDF

    doc = fitz.open(stream=file_bytes, filetype="pdf")
    parts: list[str] = []
    for page in doc:
        parts.append(page.get_text())
    doc.close()
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# XLSX
# ---------------------------------------------------------------------------

def _extract_xlsx(file_bytes: bytes) -> str:
    from openpyxl import load_workbook

    wb = load_workbook(io.BytesIO(file_bytes), read_only=True, data_only=True)
    parts: list[str] = []
    for ws in wb.worksheets:
        for row in ws.iter_rows(values_only=True):
            cells = [str(c) if c is not None else "" for c in row]
            parts.append("\t".join(cells))
    wb.close()
    return "\n".join(parts)


def _rebuild_xlsx(original_bytes: bytes, original_text: str, anonymized_text: str) -> bytes:
    from openpyxl import load_workbook

    wb = load_workbook(io.BytesIO(original_bytes))
    replacements = _build_replacement_map(original_text, anonymized_text)

    for ws in wb.worksheets:
        for row in ws.iter_rows():
            for cell in row:
                if cell.value and isinstance(cell.value, str):
                    new_val = cell.value
                    for orig, anon in replacements.items():
                        new_val = new_val.replace(orig, anon)
                    if new_val != cell.value:
                        cell.value = new_val

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_replacement_map(original_text: str, anonymized_text: str) -> dict[str, str]:
    """Build a map of original->anonymized substrings by diffing the texts.

    This works by finding token patterns in anonymized_text and mapping them
    back to what was in those positions in original_text.
    """
    import re

    token_pattern = re.compile(r"\[([A-Z_]+)_(\d{4})\]")
    replacements: dict[str, str] = {}

    # Find all tokens in anonymized text
    tokens_in_anon = list(token_pattern.finditer(anonymized_text))
    if not tokens_in_anon:
        return replacements

    # We need to reverse-engineer: for each token, find what original text it replaced
    # Strategy: walk through both texts simultaneously
    orig_pos = 0
    anon_pos = 0

    for match in tokens_in_anon:
        token = match.group(0)
        token_start = match.start()

        # Text before this token should be the same in both
        prefix_len = token_start - anon_pos
        orig_pos += prefix_len
        anon_pos = token_start

        # Find the end of the token in anonymized text
        token_end = match.end()

        # Find the next common text after the token
        after_token_anon = anonymized_text[token_end:]
        # Look for the next few chars of after_token in original
        search_len = min(20, len(after_token_anon))
        if search_len > 0:
            search_str = after_token_anon[:search_len]
            # Find this in original text starting from orig_pos
            idx = original_text.find(search_str, orig_pos)
            if idx >= 0:
                original_value = original_text[orig_pos:idx]
                if original_value:
                    replacements[original_value] = token
                orig_pos = idx
                anon_pos = token_end
                continue

        # Fallback: skip token length worth of original text
        anon_pos = token_end

    return replacements
