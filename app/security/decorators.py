"""Backend authentication and role authorization decorators."""

from functools import wraps

from flask import current_app, g, jsonify, redirect, request, url_for


def _is_api_request() -> bool:
    return request.path.startswith("/api/")


def _unauthenticated_response():
    if _is_api_request():
        return jsonify(error="authentication_required", login_url=url_for("auth.login")), 401
    return redirect(url_for("auth.login"))


def _forbidden_response(message="access_denied"):
    if _is_api_request():
        return jsonify(error=message), 403
    from flask import render_template

    return render_template("errors/403.html"), 403


def login_required(*, allow_password_change: bool = False):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = getattr(g, "current_user", None)
            if user is None:
                return _unauthenticated_response()
            if user["must_change_password"] and not allow_password_change:
                if _is_api_request():
                    return jsonify(
                        error="password_change_required",
                        change_password_url=url_for("auth.change_password_page"),
                    ), 403
                from flask import flash
                flash("Change your temporary password before continuing.", "info")
                return redirect(url_for("auth.change_password_page"))
            return view(*args, **kwargs)

        return wrapped

    return decorator


def _record_admin_access_denied(user) -> None:
    """Audit denied category/audit administration access without recursion."""
    from ..db import get_db
    from ..repositories.audit import add_audit_event

    try:
        connection = get_db()
        connection.execute("BEGIN IMMEDIATE")
        resolver = current_app.extensions.get("sedms_get_client_ip")
        add_audit_event(
            connection,
            action="ADMIN_ACCESS_DENIED",
            status="BLOCKED",
            ip_address=resolver() if resolver else None,
            user_id=user["user_id"] if user else None,
            user_identifier=user["email"] if user else None,
            target=request.path,
        )
        connection.commit()
    except Exception:
        if "connection" in locals():
            connection.rollback()
        current_app.logger.exception("Could not record denied administrative access")


def _record_document_operation_denied(user, operation: str, document_id=None) -> None:
    """Audit an authenticated role denial without calling another service."""
    from ..db import get_db
    from ..repositories.audit import add_audit_event

    connection = get_db()
    try:
        connection.execute("BEGIN IMMEDIATE")
        resolver = current_app.extensions.get("sedms_get_client_ip")
        target = f"document:{document_id}:{operation}" if document_id is not None else f"document:{operation}"
        add_audit_event(
            connection, action="DOCUMENT_ACCESS_DENIED", status="BLOCKED",
            ip_address=resolver() if resolver else None,
            user_id=user["user_id"], user_identifier=user.get("email"), target=target,
        )
        connection.commit()
    except Exception:
        connection.rollback()
        current_app.logger.exception("Could not record denied document operation")


def roles_required(*roles: str, audit_denials: bool = False,
                   denial_event: str | None = None):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = getattr(g, "current_user", None)
            if user is None:
                if audit_denials:
                    _record_admin_access_denied(None)
                return _unauthenticated_response()
            if user["must_change_password"]:
                if _is_api_request():
                    return jsonify(
                        error="password_change_required",
                        change_password_url=url_for("auth.change_password_page"),
                    ), 403
                from flask import flash
                flash("Change your temporary password before continuing.", "info")
                return redirect(url_for("auth.change_password_page"))
            if user["role"] not in roles:
                if denial_event:
                    _record_document_operation_denied(
                        user, denial_event, kwargs.get("document_id"),
                    )
                elif audit_denials:
                    _record_admin_access_denied(user)
                return _forbidden_response()
            return view(*args, **kwargs)

        return wrapped

    return decorator
