"""
vigilant/config.py
──────────────────
Settings loaded from the environment / `.env`.

The AI lane (Phase 6) is not wired in yet; when it is, it will be off by
default and must support a local model.
"""

from __future__ import annotations

import threading

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # ── GitHub ────────────────────────────────────────────────────────────────
    github_token: str = ""
    github_repo: str = ""

    # ── Replay sandbox ────────────────────────────────────────────────────────
    sandbox_timeout_seconds: int = 120
    sandbox_image: str = "vigilant-x-sandbox:latest"

    # ── Reporting ─────────────────────────────────────────────────────────────
    show_candidates: bool = False         # CANDIDATE is hidden by default
    show_api_preconditions: bool = False  # API_PRECONDITION is off by default

    # ── Logging ───────────────────────────────────────────────────────────────
    log_level: str = "INFO"


_settings: Settings | None = None
_settings_lock = threading.Lock()


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        with _settings_lock:
            if _settings is None:
                _settings = Settings()
    return _settings
