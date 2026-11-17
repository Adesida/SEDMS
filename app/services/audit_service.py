"""Read-only, validated audit-log filtering and pagination."""

from datetime import date, datetime, timedelta

from ..db import get_db
from ..repositories import audit as audit_repository

DEFAULT_PAGE_SIZE = 25
MAX_PAGE_SIZE = 100
ALLOWED_STATUSES = {"SUCCESS", "FAILED", "BLOCKED"}


class AuditFilterError(ValueError):
    """Raised when an audit filter is malformed or inconsistent."""


def _date_value(value: str | None, label: str) -> date | None:
    if not value:
        return None
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d").date()
    except (TypeError, ValueError) as error:
        raise AuditFilterError(f"{label} must be a valid date in YYYY-MM-DD format.") from error
    if parsed.isoformat() != value:
        raise AuditFilterError(f"{label} must be a valid date in YYYY-MM-DD format.")
    return parsed


def parse_filters(args) -> dict:
    action = (args.get("action") or "").strip()
    status = (args.get("status") or "").strip().upper()
    actor = (args.get("user") or "").strip()
    if len(action) > 120:
        raise AuditFilterError("Event type filter is too long.")
    if status and status not in ALLOWED_STATUSES:
        raise AuditFilterError("Choose a valid audit status.")
    if len(actor) > 160:
        raise AuditFilterError("User filter must be 160 characters or fewer.")
    start = _date_value(args.get("date_from"), "Start date")
    end = _date_value(args.get("date_to"), "End date")
    if start and end and start > end:
        raise AuditFilterError("Start date must be on or before the end date.")
    return {
        "action": action,
        "status": status,
        "user": actor,
        "date_from": start.isoformat() if start else "",
        "date_to": end.isoformat() if end else "",
        "date_before": (end + timedelta(days=1)).isoformat() if end else "",
    }


def parse_pagination(args) -> tuple[int, int]:
    try:
        page = int(args.get("page", 1))
    except (TypeError, ValueError):
        page = 1
    page = max(1, page)
    try:
        page_size = int(args.get("page_size", DEFAULT_PAGE_SIZE))
    except (TypeError, ValueError):
        page_size = DEFAULT_PAGE_SIZE
    page_size = max(1, min(page_size, MAX_PAGE_SIZE))
    return page, page_size


def list_events(filters: dict, *, page: int = 1, page_size: int = DEFAULT_PAGE_SIZE):
    # Count and fetch the first page before calculating the requested offset so
    # an out-of-range page value cannot force a huge SQLite OFFSET scan.
    rows, total = audit_repository.list_audit_events(
        get_db(), action=filters["action"] or None, status=filters["status"] or None,
        actor=filters["user"] or None, date_from=f"{filters['date_from']} 00:00:00" if filters["date_from"] else None,
        date_before=f"{filters['date_before']} 00:00:00" if filters["date_before"] else None,
        limit=page_size, offset=0,
    )
    pages = max(1, (total + page_size - 1) // page_size)
    if page > pages:
        page = pages
    if page > 1:
        rows, total = audit_repository.list_audit_events(
            get_db(), action=filters["action"] or None, status=filters["status"] or None,
            actor=filters["user"] or None, date_from=f"{filters['date_from']} 00:00:00" if filters["date_from"] else None,
            date_before=f"{filters['date_before']} 00:00:00" if filters["date_before"] else None,
            limit=page_size, offset=(page - 1) * page_size,
        )
    return [dict(row) for row in rows], total, page, pages


def list_actions() -> list[str]:
    return [row[0] for row in audit_repository.list_actions(get_db())]


def get_event(log_id: int) -> dict | None:
    row = audit_repository.get_audit_event(get_db(), log_id)
    return dict(row) if row else None
