"""Administrator user-management operations and audit rules."""

import re
import secrets
import sqlite3

from werkzeug.security import generate_password_hash

from ..db import get_db
from ..repositories.audit import add_audit_event
from ..repositories.users import (
    get_user_by_id,
    insert_user,
    list_users as repository_list_users,
    update_password,
    update_user as repository_update_user,
)
from .auth_service import PASSWORD_HASH_METHOD, client_ip

ROLE_VALUES = {"system_admin", "creator_admin", "standard_user"}
EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")


class UserManagementError(Exception):
    pass


class UserValidationError(UserManagementError):
    pass


class UserNotFoundError(UserManagementError):
    pass


class UserConflictError(UserManagementError):
    pass


def _user_payload(row) -> dict:
    return {
        "user_id": row["user_id"],
        "full_name": row["full_name"],
        "email": row["email"],
        "role": row["role"],
        "department": row["department"],
        "status": row["status"],
        "must_change_password": bool(row["must_change_password"]),
        "failed_login_count": row["failed_login_count"],
        "locked_until": row["locked_until"],
        "created_at": row["created_at"],
    }


def list_users() -> list[dict]:
    return [_user_payload(row) for row in repository_list_users(get_db())]


def _validated_user_fields(data: dict) -> tuple[str, str, str, str | None]:
    if not isinstance(data, dict):
        raise UserValidationError("Provide user details.")
    full_name = data.get("full_name")
    email = data.get("email")
    role = data.get("role")
    department = data.get("department") or None
    if not isinstance(full_name, str) or not full_name.strip() or len(full_name.strip()) > 120:
        raise UserValidationError("Full name is required and must be at most 120 characters.")
    if not isinstance(email, str) or len(email.strip()) > 254 or not EMAIL_PATTERN.fullmatch(email.strip()):
        raise UserValidationError("Enter a valid email address.")
    if not isinstance(role, str) or role not in ROLE_VALUES:
        raise UserValidationError("Select a valid user role.")
    if department is not None and (not isinstance(department, str) or len(department.strip()) > 120):
        raise UserValidationError("Department must be at most 120 characters.")
    return full_name.strip(), email.strip().casefold(), role, department.strip() if department else None


def create_user(data: dict, actor: dict) -> tuple[dict, str]:
    full_name, email, role, department = _validated_user_fields(data)
    temporary_password = secrets.token_urlsafe(18)
    password_hash = generate_password_hash(temporary_password, method=PASSWORD_HASH_METHOD)
    connection = get_db()
    try:
        connection.execute("BEGIN IMMEDIATE")
        user_id = insert_user(
            connection,
            full_name=full_name,
            email=email,
            password_hash=password_hash,
            role=role,
            department=department,
        )
        add_audit_event(
            connection,
            action="USER_CREATED",
            status="SUCCESS",
            ip_address=client_ip(),
            user_id=actor["user_id"],
            target=f"user:{user_id}",
            user_identifier=email,
        )
        add_audit_event(
            connection,
            action="ROLE_ASSIGNED",
            status="SUCCESS",
            ip_address=client_ip(),
            user_id=actor["user_id"],
            target=f"user:{user_id}:{role}",
            user_identifier=email,
        )
        created = get_user_by_id(connection, user_id)
        connection.commit()
        return _user_payload(created), temporary_password
    except sqlite3.IntegrityError as error:
        connection.rollback()
        if "users.email" in str(error).lower() or "unique constraint" in str(error).lower():
            raise UserConflictError("An account with that email already exists.") from error
        raise
    except Exception:
        connection.rollback()
        raise


def update_user(user_id: int, data: dict, actor: dict) -> dict:
    if not isinstance(data, dict) or not data:
        raise UserValidationError("Provide at least one user field to update.")
    allowed = {"full_name", "role", "department", "status"}
    if set(data) - allowed:
        raise UserValidationError("The request contains unsupported user fields.")

    connection = get_db()
    try:
        connection.execute("BEGIN IMMEDIATE")
        existing = get_user_by_id(connection, user_id)
        if existing is None:
            raise UserNotFoundError("User account not found.")

        full_name = data.get("full_name", existing["full_name"])
        role = data.get("role", existing["role"])
        department = data.get("department", existing["department"])
        status = data.get("status", existing["status"])
        if not isinstance(full_name, str) or not full_name.strip() or len(full_name.strip()) > 120:
            raise UserValidationError("Full name is required and must be at most 120 characters.")
        if not isinstance(role, str) or role not in ROLE_VALUES:
            raise UserValidationError("Select a valid user role.")
        if not isinstance(status, str) or status not in {"active", "inactive"}:
            raise UserValidationError("Select a valid account status.")
        if department is not None and (not isinstance(department, str) or len(department.strip()) > 120):
            raise UserValidationError("Department must be at most 120 characters.")

        removing_last_admin = (
            existing["role"] == "system_admin"
            and existing["status"] == "active"
            and (role != "system_admin" or status != "active")
        )
        if removing_last_admin:
            active_admins = connection.execute(
                "SELECT count(*) FROM users WHERE role = 'system_admin' AND status = 'active'"
            ).fetchone()[0]
            if active_admins <= 1:
                raise UserValidationError("The last active System Administrator cannot be deactivated or demoted.")

        normalized_name = full_name.strip()
        normalized_department = department.strip() if department else None
        repository_update_user(
            connection,
            user_id,
            full_name=normalized_name,
            role=role,
            department=normalized_department,
            status=status,
        )
        if role != existing["role"]:
            add_audit_event(
                connection,
                action="USER_ROLE_CHANGED",
                status="SUCCESS",
                ip_address=client_ip(),
                user_id=actor["user_id"],
                target=f"user:{user_id}:{existing['role']}->{role}",
                user_identifier=existing["email"],
            )
        if status != existing["status"]:
            add_audit_event(
                connection,
                action="USER_DEACTIVATED" if status == "inactive" else "USER_REACTIVATED",
                status="SUCCESS",
                ip_address=client_ip(),
                user_id=actor["user_id"],
                target=f"user:{user_id}",
                user_identifier=existing["email"],
            )
        if normalized_name != existing["full_name"] or normalized_department != existing["department"]:
            add_audit_event(
                connection,
                action="USER_PROFILE_UPDATED",
                status="SUCCESS",
                ip_address=client_ip(),
                user_id=actor["user_id"],
                target=f"user:{user_id}",
                user_identifier=existing["email"],
            )
        updated = _user_payload(get_user_by_id(connection, user_id))
        connection.commit()
        return updated
    except Exception:
        connection.rollback()
        raise


def reset_password(user_id: int, actor: dict) -> tuple[dict, str]:
    temporary_password = secrets.token_urlsafe(18)
    encoded = generate_password_hash(temporary_password, method=PASSWORD_HASH_METHOD)
    connection = get_db()
    try:
        connection.execute("BEGIN IMMEDIATE")
        user = get_user_by_id(connection, user_id)
        if user is None:
            raise UserNotFoundError("User account not found.")
        update_password(connection, user_id, encoded, must_change=True)
        add_audit_event(
            connection,
            action="ADMIN_PASSWORD_RESET",
            status="SUCCESS",
            ip_address=client_ip(),
            user_id=actor["user_id"],
            target=f"user:{user_id}",
            user_identifier=user["email"],
        )
        updated = _user_payload(get_user_by_id(connection, user_id))
        connection.commit()
        return updated, temporary_password
    except Exception:
        connection.rollback()
        raise
