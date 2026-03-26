"""Configuration for Anonym2."""

from __future__ import annotations

import logging
import secrets
from pathlib import Path

from pydantic_settings import BaseSettings

logger = logging.getLogger("anonym2")

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"


class Settings(BaseSettings):
    # Server
    host: str = "0.0.0.0"
    port: int = 8000
    debug: bool = False
    open_browser: bool = True

    # Database (SQLite by default — zero config)
    database_path: str = str(DATA_DIR / "anonym2.db")

    # Encryption key for mapping data at rest (Fernet, base64url 32 bytes)
    encryption_key: str = ""

    # CORS
    cors_origins: str = "*"

    # Max upload size (bytes) — 50 MB default
    max_upload_bytes: int = 50 * 1024 * 1024

    # Max text length (characters)
    max_text_length: int = 500_000

    model_config = {"env_file": ".env", "env_prefix": "ANONYM2_", "extra": "ignore"}

    def get_cors_origins(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    def ensure_encryption_key(self) -> str:
        if not self.encryption_key:
            self.encryption_key = secrets.token_urlsafe(32)
            logger.warning(
                "ENCRYPTION_KEY not set — auto-generated. "
                "Set ANONYM2_ENCRYPTION_KEY for persistent encryption across restarts."
            )
        return self.encryption_key


settings = Settings()
