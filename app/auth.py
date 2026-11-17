"""Authentication routes and current-session loading."""

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

from .db import get_db
from .repositories.audit import add_audit_event
from .repositories.users import get_user_by_id
from .security.decorators import login_required
from .services.auth_service import authenticate, change_password, client_ip, validate_password

auth_bp = Blueprint("auth", __name__)


def load_current_user() -> None:
    """Reload role and status from SQLite on every request."""
    g.current_user = None
    user_id = session.get("user_id")
    if user_id is None:
        return
    try:
        user_id = int(user_id)
    except (TypeError, ValueError):
        session.clear()
        return
    user = get_user_by_id(get_db(), user_id)
    if user is None or user["status"] != "active":
        if user is not None:
            add_audit_event(
                get_db(), action="SESSION_REJECTED_DEACTIVATED", status="BLOCKED",
                ip_address=client_ip(), user_id=user_id, user_identifier=user["email"],
            )
            get_db().commit()
        session.clear()
        return
    g.current_user = dict(user)


def _destination_for(user: dict) -> str:
    if user["must_change_password"]:
        return url_for("auth.change_password_page")
    if user["role"] == "system_admin":
        return url_for("admin.dashboard")
    return url_for("user_home")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if g.get("current_user") is not None:
        return redirect(_destination_for(g.current_user))
    error = None
    if request.method == "POST":
        email = request.form.get("email", "")
        password = request.form.get("password", "")
        user, _result = authenticate(email, password)
        if user is None:
            # Same message for unknown, inactive, wrong-password, and locked accounts.
            error = "Unable to sign in with those details. Check them or wait for any temporary lockout to expire."
        else:
            session.clear()  # Rotate the signed session contents after authentication.
            session.permanent = True
            session["user_id"] = user["user_id"]
            return redirect(_destination_for(user))
    return render_template("login.html", error=error), (401 if error else 200)


@auth_bp.post("/logout")
@login_required(allow_password_change=True)
def logout():
    user = g.current_user
    connection = get_db()
    add_audit_event(
        connection, action="LOGOUT_SUCCESS", status="SUCCESS", ip_address=client_ip(),
        user_id=user["user_id"], user_identifier=user["email"],
    )
    connection.commit()
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("auth.login"))


@auth_bp.route("/account/change-password", methods=["GET", "POST"])
@login_required(allow_password_change=True)
def change_password_page():
    error = None
    if request.method == "POST":
        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirmation = request.form.get("confirm_password", "")
        user = g.current_user
        if not user["must_change_password"] and not check_password_hash(user["password_hash"], current_password):
            error = "The current password is incorrect."
        elif new_password != confirmation:
            error = "The new passwords do not match."
        elif new_password == current_password:
            error = "Choose a password different from the current password."
        else:
            error = validate_password(new_password)
        if error is None:
            change_password(user["user_id"], new_password)
            flash("Your password has been changed.", "success")
            return redirect(url_for("user_home") if user["role"] != "system_admin" else url_for("admin.dashboard"))
    return render_template("change_password.html", error=error)
