"""Validated and audited category administration."""

import sqlite3

from flask import current_app

from ..db import get_db
from ..repositories import categories as category_repository
from ..repositories.audit import add_audit_event

MAX_CATEGORY_NAME_LENGTH = 100


class CategoryError(Exception):
    """Base class for category administration failures."""


class CategoryValidationError(CategoryError):
    pass


class CategoryNotFoundError(CategoryError):
    pass


class CategoryConflictError(CategoryError):
    pass


class CategoryInUseError(CategoryError):
    pass


def _audit(connection, actor: dict, action: str, category_id: int | str, name: str,
           *, status: str = "SUCCESS") -> None:
    resolver = current_app.extensions.get("sedms_get_client_ip")
    add_audit_event(
        connection,
        action=action,
        status=status,
        ip_address=resolver() if resolver else None,
        user_id=actor["user_id"],
        user_identifier=actor["email"],
        target=f"category:{category_id}:{name}",
    )


def _record_rejected_operation(actor: dict, action: str, status: str,
                               category_id: int | str, name: str) -> None:
    """Persist one rejected-operation event without changing category data."""
    connection = get_db()
    try:
        connection.execute("BEGIN IMMEDIATE")
        _audit(connection, actor, action, category_id, name, status=status)
        connection.commit()
    except Exception:
        connection.rollback()
        # Do not trigger another category or audit operation here.
        raise


def _attempted_name(value) -> str:
    if not isinstance(value, str):
        return "invalid-input"
    return value.replace("\x00", "")[:MAX_CATEGORY_NAME_LENGTH]


def _validated_name(value) -> str:
    if not isinstance(value, str):
        raise CategoryValidationError("Enter a category name.")
    name = value.strip()
    if not name or "\x00" in name:
        raise CategoryValidationError("Category name cannot be empty.")
    if len(name) > MAX_CATEGORY_NAME_LENGTH:
        raise CategoryValidationError(f"Category name must be {MAX_CATEGORY_NAME_LENGTH} characters or fewer.")
    return name


def list_categories() -> list[dict]:
    return [dict(row) for row in category_repository.list_categories(get_db())]


def create_category(value, actor: dict) -> dict:
    try:
        name = _validated_name(value)
    except CategoryValidationError:
        _record_rejected_operation(actor, "CATEGORY_CREATE_FAILED", "FAILED", "new", _attempted_name(value))
        raise
    connection = get_db()
    try:
        connection.execute("BEGIN IMMEDIATE")
        if any(row["name"].casefold() == name.casefold() for row in category_repository.list_categories(connection)):
            raise CategoryConflictError("A category with that name already exists.")
        category_id = category_repository.insert_category(connection, name)
        _audit(connection, actor, "CATEGORY_CREATED", category_id, name)
        connection.commit()
        return {"category_id": category_id, "name": name}
    except CategoryConflictError:
        connection.rollback()
        _record_rejected_operation(actor, "CATEGORY_CREATE_FAILED", "FAILED", "new", name)
        raise
    except sqlite3.IntegrityError as error:
        connection.rollback()
        _record_rejected_operation(actor, "CATEGORY_CREATE_FAILED", "FAILED", "new", name)
        raise CategoryConflictError("A category with that name already exists.") from error
    except Exception:
        connection.rollback()
        raise


def rename_category(category_id: int, value, actor: dict) -> dict:
    try:
        name = _validated_name(value)
    except CategoryValidationError:
        _record_rejected_operation(actor, "CATEGORY_RENAME_FAILED", "FAILED", category_id, _attempted_name(value))
        raise
    connection = get_db()
    try:
        connection.execute("BEGIN IMMEDIATE")
        existing = category_repository.get_category(connection, category_id)
        if existing is None:
            raise CategoryNotFoundError("Category not found.")
        if any(
            row["category_id"] != category_id and row["name"].casefold() == name.casefold()
            for row in category_repository.list_categories(connection)
        ):
            raise CategoryConflictError("A category with that name already exists.")
        category_repository.rename_category(connection, category_id, name)
        _audit(connection, actor, "CATEGORY_RENAMED", category_id, name)
        connection.commit()
        return {"category_id": category_id, "name": name}
    except CategoryConflictError:
        connection.rollback()
        _record_rejected_operation(actor, "CATEGORY_RENAME_FAILED", "FAILED", category_id, name)
        raise
    except sqlite3.IntegrityError as error:
        connection.rollback()
        _record_rejected_operation(actor, "CATEGORY_RENAME_FAILED", "FAILED", category_id, name)
        raise CategoryConflictError("A category with that name already exists.") from error
    except Exception:
        connection.rollback()
        raise


def delete_category(category_id: int, actor: dict) -> None:
    connection = get_db()
    existing = None
    try:
        connection.execute("BEGIN IMMEDIATE")
        existing = category_repository.get_category(connection, category_id)
        if existing is None:
            raise CategoryNotFoundError("Category not found.")
        if category_repository.category_document_count(connection, category_id):
            raise CategoryInUseError(
                "This category is assigned to one or more documents. Reassign those documents before removing it."
            )
        category_repository.delete_category(connection, category_id)
        _audit(connection, actor, "CATEGORY_DELETED", category_id, existing["name"])
        connection.commit()
    except CategoryInUseError:
        connection.rollback()
        name = existing["name"] if existing is not None else "unknown"
        _record_rejected_operation(actor, "CATEGORY_DELETE_BLOCKED", "BLOCKED", category_id, name)
        raise
    except sqlite3.IntegrityError as error:
        connection.rollback()
        name = existing["name"] if existing is not None else "unknown"
        _record_rejected_operation(actor, "CATEGORY_DELETE_BLOCKED", "BLOCKED", category_id, name)
        raise CategoryInUseError(
            "This category is assigned to one or more documents. Reassign those documents before removing it."
        ) from error
    except Exception:
        connection.rollback()
        raise
