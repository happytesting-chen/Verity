"""
api/config/settings.py — centralised environment configuration
==============================================================

Loads variables from the `api/config/.env` file (if present) and exposes
them as attributes of a single ``settings`` object that any module can import.

Usage
-----
    from api.config import settings

    print(settings.ANTHROPIC_API_KEY)

All values are strings unless stated otherwise in the variable listing below.
Missing optional variables return ``None``; missing required variables raise
``RuntimeError`` at import time so the problem is caught early.

Adding a new variable
---------------------
1. Add it to the `.env` file:   MY_VAR=some_value
2. Declare it in ``_Config.__init__`` using ``self._get``, ``self._get_int`, or ``self._require``.

"""

import os
from pathlib import Path

from dotenv import load_dotenv

# Resolve the parent folder (i.e. api/config/settings.py -> api/config/)
_PARENT = Path(__file__).resolve().parent
_ENV_FILE = _PARENT / ".env"

# Load .env into the process environment; existing env vars are NOT overwritten
# (override=False), so values set in the shell or by Docker always win.
load_dotenv(_ENV_FILE, override=False)


class _Settings:
    """Namespace object that holds all configuration values.

    Use the module-level ``settings`` singleton — do **not** instantiate this
    class directly.
    """

    def __init__(self) -> None:
        self.DEFAULT_TEST_SUBNET: str = self._require("DEFAULT_TEST_SUBNET")

        self.OLLAMA_BASE_URL: str = self._get(
            "OLLAMA_BASE_URL", "http://localhost:11434"
        )
        self.OLLAMA_DEFAULT_MODEL: str | None = self._get(
            "OLLAMA_DEFAULT_MODEL", "llama3"
        )
        self.OLLAMA_DEFAULT_MAX_TOKENS: str | None = self._get_int(
            "OLLAMA_DEFAULT_MAX_TOKENS", 2048
        )

        self.ANTHROPIC_API_KEY: str | None = self._get("ANTHROPIC_API_KEY")
        self.ANTHROPIC_DEFAULT_MODEL: str | None = self._get(
            "ANTHROPIC_DEFAULT_MODEL", "claude-sonnet-4-6"
        )
        self.ANTHROPIC_DEFAULT_MAX_TOKENS: str | None = self._get_int(
            "ANTHROPIC_DEFAULT_MAX_TOKENS", 1024
        )

        self.LOGGING_LEVEL = self._get("LOGGING_LEVEL", "INFO").upper()

    # ── helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _get_int(key: str, default: int | None = None) -> int | None:
        """Return the integer value of env var *key*, or *default* if it is absent/empty."""
        try:
            value = int(os.environ.get(key, default))
            return value if value != "" else default
        except (ValueError, TypeError):
            return default

    @staticmethod
    def _get(key: str, default: str | None = None) -> str | None:
        """Return the string value of env var *key*, or *default* if it is absent/empty."""
        value = os.environ.get(key, default)
        return value if value != "" else default

    @staticmethod
    def _require(key: str) -> str:
        """Return the string value of env var *key*, raising ``RuntimeError`` when missing."""
        value = os.environ.get(key, "")
        if not value:
            raise RuntimeError(
                f"Required environment variable '{key}' is not set. "
                f"Add it to {_ENV_FILE} or export it in your shell."
            )
        return value


#: Module-level singleton — import and use this directly.
settings = _Settings()
