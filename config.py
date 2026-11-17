"""Environment-backed application configuration."""

import os
import re
from pathlib import Path
from datetime import timedelta

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent
PROCESS_SECRET_KEY = os.environ.get("SECRET_KEY")
load_dotenv(PROJECT_ROOT / ".env")


def _as_bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


_SECRET_PLACEHOLDER_MARKERS = (
    "change-me",
    "changeme",
    "changeit",
    "replace",
    "placeholder",
    "example",
    "sample",
    "default",
    "development",
    "devsecret",
    "testing",
    "testonly",
    "password",
    "insert",
    "secret",
    "generate",
)
_OBVIOUS_SEQUENCES = re.compile(
    r"^(?:0123456789|abcdefghijklmnopqrstuvwxyz|qwertyuiop|asdfghjkl|zxcvbnm)+$"
)
_REPEATED_PATTERN = re.compile(r"^(.{1,8})\1+$")


def is_acceptable_secret_key(value: object) -> bool:
    """Reject short, instructional, or trivially patterned Flask secrets."""
    if not isinstance(value, str) or len(value) < 32:
        return False

    normalized = re.sub(r"[^a-z0-9]", "", value.lower())
    if not normalized or any(marker.replace("-", "") in normalized for marker in _SECRET_PLACEHOLDER_MARKERS):
        return False
    if (
        len(set(value)) == 1
        or _OBVIOUS_SEQUENCES.fullmatch(normalized)
        or _REPEATED_PATTERN.fullmatch(normalized)
    ):
        return False
    return True


class Config:
    ENVIRONMENT = os.environ.get("SEDMS_ENV", "development").strip().lower()
    SECRET_KEY = os.environ.get("SECRET_KEY", "").strip()

    INSTANCE_PATH = Path(os.environ.get("SEDMS_INSTANCE_PATH", PROJECT_ROOT / "instance")).resolve()
    DATABASE_PATH = Path(os.environ.get("SEDMS_DATABASE", INSTANCE_PATH / "sedms.sqlite3")).resolve()
    PRIVATE_UPLOAD_PATH = Path(os.environ.get("SEDMS_UPLOAD_FOLDER", INSTANCE_PATH / "uploads")).resolve()

    MAX_CONTENT_LENGTH = 7_100_000  # File bytes are independently capped at exactly 7,000,000.
    MAX_DOCUMENT_BYTES = 7_000_000
    SESSION_COOKIE_NAME = "sedms_session"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = ENVIRONMENT == "production" or _as_bool(
        os.environ.get("SESSION_COOKIE_SECURE"), False
    )
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)
    TRUSTED_PROXIES = tuple(
        item.strip()
        for item in os.environ.get("SEDMS_TRUSTED_PROXIES", "").split(",")
        if item.strip()
    )
    TEMPLATES_AUTO_RELOAD = ENVIRONMENT == "development"
    DEBUG = False
    TESTING = False

