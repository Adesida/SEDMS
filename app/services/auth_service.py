"""Authentication, password changes, lockout, and audit rules."""

import secrets
from datetime import datetime, timedelta, timezone

from flask import current_app
from werkzeug.security import check_password_hash, generate_password_hash

from ..db import get_db
from ..repositories.audit import add_audit_event
from ..repositories.users import (
    get_user_by_email,
    get_user_by_id,
    record_login_failure,
    record_login_success,
    update_password,
)

FAILED_LOGIN_LIMIT = 5
LOCKOUT_DURATION = timedelta(minutes=15)
PASSWORD_MIN_LENGTH = 10
PASSWORD_MAX_LENGTH = 128
PASSWORD_HASH_METHOD = "pbkdf2:sha256:600000"
_DUMMY_PASSWORD_HASH = generate_password_hash(secrets.token_urlsafe(32), method=PASSWORD_HASH_METHOD)


def client_ip() -> str | None:
    resolver = current_app.extensions.get("sedms_get_client_ip")
    return resolver() if resolver else None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_lockout(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        # Fail closed for malformed persisted lockout values.
        return datetime.max.replace(tzinfo=timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _verify_password(stored_hash: str, password: str) -> bool:
    try:
        return check_password_hash(stored_hash, password)
    except (ValueError, TypeError):
        return False


def authenticate(email: str, password: str) -> tuple[dict | None, str]:
    """Authenticate and atomically record counters and audit events."""
    connection = get_db()
    normalized_email = (email or "").strip().casefold()[:254]
    password = password if isinstance(password, str) and len(password) <= 256 else ""
    initial = get_user_by_email(connection, normalized_email) if normalized_email else None
    initial_hash = initial["password_hash"] if initial else _DUMMY_PASSWORD_HASH
    initial_password_matches = _verify_password(initial_hash, password)

    ip_address = client_ip()
    now = _now()
    try:
        connection.execute("BEGIN IMMEDIATE")
        user = get_user_by_email(connection, normalized_email) if normalized_email else None
        if user is None:
            # Password verification already ran against the real or dummy hash
            # before taking the write lock; there is no account to authenticate.
            add_audit_event(
                connection,
                action="LOGIN_FAILED",
                status="FAILED",
                ip_address=ip_address,
                user_identifier=normalized_email or None,
            )
            connection.commit()
            return None, "failed"

        if user["status"] != "active":
            add_audit_event(
                connection,
                action="LOGIN_FAILED",
                status="FAILED",
                ip_address=ip_address,
                user_id=user["user_id"],
                user_identifier=normalized_email,
            )
            connection.commit()
            return None, "failed"

        lockout_until = _parse_lockout(user["locked_until"])
        if lockout_until and lockout_until > now:
            add_audit_event(
                connection,
                action="LOGIN_BLOCKED_LOCKOUT",
                status="BLOCKED",
                ip_address=ip_address,
                user_id=user["user_id"],
                user_identifier=normalized_email,
            )
            connection.commit()
            return None, "locked"

        if lockout_until is not None and lockout_until <= now:
            # Start a fresh failure window when the expired account next attempts
            # to authenticate. This reset is within the same write transaction as
            # the attempt, so concurrent requests cannot inherit a stale count.
            record_login_success(connection, user["user_id"])
            user = get_user_by_id(connection, user["user_id"])

        if initial is None or initial["password_hash"] != user["password_hash"]:
            password_matches = _verify_password(user["password_hash"], password)
        else:
            password_matches = initial_password_matches

        if not password_matches:
            failure_count = user["failed_login_count"] + 1
            locked_until_value = None
            locked_now = failure_count >= FAILED_LOGIN_LIMIT
            if locked_now:
                locked_until_value = (now + LOCKOUT_DURATION).isoformat(timespec="seconds")
            record_login_failure(connection, user["user_id"], failure_count, locked_until_value)
            add_audit_event(
                connection,
                action="LOGIN_FAILED",
                status="FAILED",
                ip_address=ip_address,
                user_id=user["user_id"],
                user_identifier=normalized_email,
            )
            if locked_now:
                add_audit_event(
                    connection,
                    action="ACCOUNT_LOCKED",
                    status="BLOCKED",
                    ip_address=ip_address,
                    user_id=user["user_id"],
                    user_identifier=normalized_email,
                )
            connection.commit()
            return None, "locked" if locked_now else "failed"

        record_login_success(connection, user["user_id"])
        add_audit_event(
            connection,
            action="LOGIN_SUCCESS",
            status="SUCCESS",
            ip_address=ip_address,
            user_id=user["user_id"],
            user_identifier=normalized_email,
        )
        refreshed = get_user_by_id(connection, user["user_id"])
        connection.commit()
        return dict(refreshed), "success"
    except Exception:
        connection.rollback()
        raise


def change_password(user_id: int, new_password: str) -> None:
    encoded = generate_password_hash(new_password, method=PASSWORD_HASH_METHOD)
    connection = get_db()
    try:
        connection.execute("BEGIN IMMEDIATE")
        user = get_user_by_id(connection, user_id)
        if user is None or user["status"] != "active":
            raise LookupError("The account is not available.")
        update_password(connection, user_id, encoded, must_change=False)
        add_audit_event(
            connection,
            action="PASSWORD_CHANGED",
            status="SUCCESS",
            ip_address=client_ip(),
            user_id=user_id,
            user_identifier=user["email"],
        )
        connection.commit()
    except Exception:
        connection.rollback()
        raise


def validate_password(password: str) -> str | None:
    if not isinstance(password, str) or len(password) < PASSWORD_MIN_LENGTH:
        return f"Password must be at least {PASSWORD_MIN_LENGTH} characters long."
    if len(password) > PASSWORD_MAX_LENGTH:
        return f"Password must be no more than {PASSWORD_MAX_LENGTH} characters long."
    return None
