"""System Administrator user-management pages and JSON endpoints."""

from flask import Blueprint, current_app, flash, g, jsonify, redirect, render_template, request, url_for

from .security.decorators import roles_required
from .services import user_service
from .services.user_service import (
    UserConflictError, UserManagementError, UserNotFoundError, UserValidationError,
)
from .services import audit_service, category_service
from .services.audit_service import AuditFilterError
from .services.category_service import (
    CategoryConflictError, CategoryError, CategoryInUseError,
    CategoryNotFoundError, CategoryValidationError,
)

admin_bp = Blueprint("admin", __name__)


@admin_bp.get("/admin")
@roles_required("system_admin")
def dashboard():
    users = user_service.list_users()
    return render_template("admin/dashboard.html", user_count=len(users), active_count=sum(u["status"] == "active" for u in users))


@admin_bp.route("/admin/users", methods=["GET", "POST"])
@roles_required("system_admin")
def users_page():
    if request.method == "POST":
        try:
            created, temporary_password = user_service.create_user(request.form.to_dict(), g.current_user)
        except UserManagementError as error:
            return render_template("admin/users.html", users=user_service.list_users(), error=str(error)), 400
        return render_template("admin/temporary_credential.html", account=created, temporary_password=temporary_password, reset=False)
    return render_template("admin/users.html", users=user_service.list_users(), error=None)


@admin_bp.post("/admin/users/<int:user_id>/update")
@roles_required("system_admin")
def update_user_page(user_id: int):
    try:
        user_service.update_user(user_id, request.form.to_dict(), g.current_user)
        flash("User account updated.", "success")
    except UserManagementError as error:
        flash(str(error), "error")
    return redirect(url_for("admin.users_page"))


@admin_bp.post("/admin/users/<int:user_id>/reset-password")
@roles_required("system_admin")
def reset_password_page(user_id: int):
    try:
        account, temporary_password = user_service.reset_password(user_id, g.current_user)
    except UserManagementError as error:
        flash(str(error), "error")
        return redirect(url_for("admin.users_page"))
    return render_template("admin/temporary_credential.html", account=account, temporary_password=temporary_password, reset=True)


@admin_bp.get("/admin/categories")
@roles_required("system_admin", audit_denials=True)
def categories_page():
    return render_template("admin/categories.html", categories=category_service.list_categories())


def _category_api_error(error: CategoryError):
    if isinstance(error, CategoryNotFoundError):
        return jsonify(error="category_not_found", message=str(error)), 404
    if isinstance(error, CategoryConflictError):
        return jsonify(error="category_conflict", message=str(error)), 409
    if isinstance(error, CategoryInUseError):
        return jsonify(error="category_in_use", message=str(error)), 409
    if isinstance(error, CategoryValidationError):
        return jsonify(error="invalid_category", message=str(error)), 400
    current_app.logger.exception("Category administration request failed")
    return jsonify(error="category_operation_failed", message="The category operation could not be completed."), 500


@admin_bp.get("/api/admin/categories")
@roles_required("system_admin", audit_denials=True)
def api_list_categories():
    return jsonify(categories=category_service.list_categories())


@admin_bp.post("/api/admin/categories")
@roles_required("system_admin", audit_denials=True)
def api_create_category():
    data = request.get_json(silent=True)
    try:
        category = category_service.create_category(data.get("name") if isinstance(data, dict) else None, g.current_user)
        return jsonify(category=category), 201
    except CategoryError as error:
        return _category_api_error(error)


@admin_bp.patch("/api/admin/categories/<int:category_id>")
@roles_required("system_admin", audit_denials=True)
def api_rename_category(category_id: int):
    data = request.get_json(silent=True)
    try:
        category = category_service.rename_category(
            category_id, data.get("name") if isinstance(data, dict) else None, g.current_user,
        )
        return jsonify(category=category)
    except CategoryError as error:
        return _category_api_error(error)


@admin_bp.delete("/api/admin/categories/<int:category_id>")
@roles_required("system_admin", audit_denials=True)
def api_delete_category(category_id: int):
    try:
        category_service.delete_category(category_id, g.current_user)
        return jsonify(deleted=True)
    except CategoryError as error:
        return _category_api_error(error)


@admin_bp.get("/admin/audit-logs")
@roles_required("system_admin", audit_denials=True)
def audit_logs_page():
    try:
        filters = audit_service.parse_filters(request.args)
        page, page_size = audit_service.parse_pagination(request.args)
        events, total, page, pages = audit_service.list_events(filters, page=page, page_size=page_size)
    except AuditFilterError as error:
        return render_template(
            "admin/audit_logs.html", error=str(error), events=[], total=0,
            page=1, pages=1, page_size=audit_service.DEFAULT_PAGE_SIZE,
            filters={"action": "", "status": "", "user": "", "date_from": "", "date_to": ""},
            actions=audit_service.list_actions(),
        ), 400
    return render_template(
        "admin/audit_logs.html", error=None, events=events, total=total,
        page=page, pages=pages, page_size=page_size, filters=filters,
        actions=audit_service.list_actions(),
    )


def _audit_api_query():
    try:
        filters = audit_service.parse_filters(request.args)
        page, page_size = audit_service.parse_pagination(request.args)
        events, total, page, pages = audit_service.list_events(filters, page=page, page_size=page_size)
        return jsonify(
            events=events,
            pagination={"page": page, "pages": pages, "page_size": page_size, "total": total},
            filters={key: filters[key] for key in ("action", "status", "user", "date_from", "date_to")},
        )
    except AuditFilterError as error:
        return jsonify(error="invalid_audit_filter", message=str(error)), 400


@admin_bp.get("/api/admin/audit-logs")
@roles_required("system_admin", audit_denials=True)
def api_list_audit_logs():
    return _audit_api_query()


@admin_bp.get("/api/admin/audit-logs/<int:log_id>")
@roles_required("system_admin", audit_denials=True)
def api_get_audit_log(log_id: int):
    event = audit_service.get_event(log_id)
    if event is None:
        return jsonify(error="audit_event_not_found"), 404
    return jsonify(event=event)


def _api_error(error: Exception):
    if isinstance(error, UserNotFoundError):
        return jsonify(error="user_not_found", message=str(error)), 404
    if isinstance(error, UserConflictError):
        return jsonify(error="email_conflict", message=str(error)), 409
    if isinstance(error, UserValidationError):
        return jsonify(error="invalid_request", message=str(error)), 400
    current_app.logger.exception("User management request failed")
    return jsonify(error="request_failed"), 500


@admin_bp.get("/api/admin/users")
@roles_required("system_admin")
def api_list_users():
    return jsonify(users=user_service.list_users())


@admin_bp.post("/api/admin/users")
@roles_required("system_admin")
def api_create_user():
    try:
        account, temporary_password = user_service.create_user(request.get_json(silent=True), g.current_user)
        return jsonify(user=account, temporary_password=temporary_password), 201
    except UserManagementError as error:
        return _api_error(error)


@admin_bp.patch("/api/admin/users/<int:user_id>")
@roles_required("system_admin")
def api_update_user(user_id: int):
    try:
        return jsonify(user=user_service.update_user(user_id, request.get_json(silent=True), g.current_user))
    except UserManagementError as error:
        return _api_error(error)


@admin_bp.post("/api/admin/users/<int:user_id>/reset-password")
@roles_required("system_admin")
def api_reset_password(user_id: int):
    try:
        account, temporary_password = user_service.reset_password(user_id, g.current_user)
        return jsonify(user=account, temporary_password=temporary_password)
    except UserManagementError as error:
        return _api_error(error)
