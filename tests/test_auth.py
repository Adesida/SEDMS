"""Authentication, session, role, user-management, and audit acceptance tests."""

import re
from datetime import timedelta

import pytest
from werkzeug.security import check_password_hash, generate_password_hash

from app.db import get_db
from app.services.auth_service import PASSWORD_HASH_METHOD


@pytest.fixture
def auth_app(initialized_app):
    with initialized_app.app_context():
        get_db().execute(
            "INSERT INTO users (full_name, email, password_hash, role, status, must_change_password) "
            "VALUES (?, ?, ?, ?, 'active', 0)",
            ("Root Admin", "root@example.edu", generate_password_hash("Root-Password-482!", method=PASSWORD_HASH_METHOD), "system_admin"),
        )
        get_db().commit()
    return initialized_app


@pytest.fixture
def auth_client(auth_app):
    return auth_app.test_client()


def csrf_token(client):
    response = client.get("/admin/users")
    if response.status_code != 200:
        response = client.get("/account/change-password")
    if response.status_code != 200:
        response = client.get("/login")
    assert response.status_code == 200
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', response.get_data(as_text=True))
    assert match, "login page should expose the CSRF token for same-origin JSON requests"
    return match.group(1)


def login(client, email="root@example.edu", password="Root-Password-482!"):
    token = csrf_token(client)
    return client.post("/login", data={"csrf_token": token, "email": email, "password": password})


def add_user(app, *, name, email, role="standard_user", password="User-Password-482!", must_change=0, status="active"):
    with app.app_context():
        cursor = get_db().execute(
            "INSERT INTO users (full_name, email, password_hash, role, status, must_change_password) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (name, email, generate_password_hash(password, method=PASSWORD_HASH_METHOD), role, status, must_change),
        )
        get_db().commit()
        return cursor.lastrowid


def admin_login(client):
    response = login(client)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/admin")


def test_login_success_resets_counters_sets_session_and_audits(auth_app, auth_client):
    with auth_app.app_context():
        get_db().execute("UPDATE users SET failed_login_count = 3 WHERE email = ?", ("root@example.edu",))
        get_db().commit()
    response = login(auth_client)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/admin")
    with auth_client.session_transaction() as session:
        assert session["user_id"] == 1
        assert session.permanent is True
    with auth_app.app_context():
        user = get_db().execute("SELECT failed_login_count, locked_until FROM users WHERE user_id = 1").fetchone()
        audit = get_db().execute(
            "SELECT user_id, action, status, occurred_at, ip_address FROM audit_logs ORDER BY log_id DESC LIMIT 1"
        ).fetchone()
    assert tuple(user) == (0, None)
    assert audit[0] == 1
    assert tuple(audit[1:3]) == ("LOGIN_SUCCESS", "SUCCESS")
    assert audit[3] and audit[4]


def test_failed_login_uses_generic_message_and_tracks_failure(auth_app, auth_client):
    response = login(auth_client, password="incorrect")
    assert response.status_code == 401
    assert b"Unable to sign in with those details" in response.data
    with auth_app.app_context():
        user = get_db().execute("SELECT failed_login_count FROM users WHERE user_id = 1").fetchone()
        event = get_db().execute("SELECT action, status FROM audit_logs ORDER BY log_id DESC LIMIT 1").fetchone()
    assert user[0] == 1
    assert tuple(event) == ("LOGIN_FAILED", "FAILED")


def test_unknown_email_has_same_failure_response(auth_client):
    response = login(auth_client, email="unknown@example.edu", password="not-a-password")
    assert response.status_code == 401
    assert b"Unable to sign in with those details" in response.data


def test_five_failures_lock_account_and_audit_lockout(auth_app, auth_client):
    token = csrf_token(auth_client)
    for _ in range(5):
        response = auth_client.post("/login", data={"csrf_token": token, "email": "root@example.edu", "password": "wrong"})
        assert response.status_code == 401
    with auth_app.app_context():
        user = get_db().execute("SELECT failed_login_count, locked_until FROM users WHERE user_id = 1").fetchone()
        actions = [row[0] for row in get_db().execute("SELECT action FROM audit_logs ORDER BY log_id")]
    assert user[0] == 5 and user[1]
    assert actions[-2:] == ["LOGIN_FAILED", "ACCOUNT_LOCKED"]
    blocked = auth_client.post("/login", data={"csrf_token": token, "email": "root@example.edu", "password": "Root-Password-482!"})
    assert blocked.status_code == 401
    with auth_app.app_context():
        assert get_db().execute("SELECT action FROM audit_logs ORDER BY log_id DESC LIMIT 1").fetchone()[0] == "LOGIN_BLOCKED_LOCKOUT"


def test_expired_lockout_allows_login_and_success_clears_counters(auth_app, auth_client):
    with auth_app.app_context():
        get_db().execute("UPDATE users SET failed_login_count=5, locked_until='2000-01-01T00:00:00+00:00' WHERE user_id=1")
        get_db().commit()
    assert login(auth_client).status_code == 302
    with auth_app.app_context():
        row = get_db().execute("SELECT failed_login_count, locked_until FROM users WHERE user_id=1").fetchone()
    assert tuple(row) == (0, None)


def test_expired_lockout_wrong_password_starts_new_window_and_relocks_on_fifth(auth_app, auth_client):
    with auth_app.app_context():
        get_db().execute(
            "UPDATE users SET failed_login_count=5, locked_until='2000-01-01T00:00:00+00:00' WHERE user_id=1"
        )
        get_db().commit()

    token = csrf_token(auth_client)
    first = auth_client.post(
        "/login", data={"csrf_token": token, "email": "root@example.edu", "password": "wrong"}
    )
    assert first.status_code == 401
    with auth_app.app_context():
        row = get_db().execute(
            "SELECT failed_login_count, locked_until FROM users WHERE user_id=1"
        ).fetchone()
    assert tuple(row) == (1, None)

    for attempt in range(4):
        response = auth_client.post(
            "/login", data={"csrf_token": token, "email": "root@example.edu", "password": "wrong"}
        )
        assert response.status_code == 401
        with auth_app.app_context():
            row = get_db().execute(
                "SELECT failed_login_count, locked_until FROM users WHERE user_id=1"
            ).fetchone()
        assert row[0] == attempt + 2
        if attempt < 3:
            assert row[1] is None
    assert row[1] is not None
    with auth_app.app_context():
        events = [
            row[0]
            for row in get_db().execute(
                "SELECT action FROM audit_logs ORDER BY log_id DESC LIMIT 2"
            )
        ]
    assert events == ["ACCOUNT_LOCKED", "LOGIN_FAILED"]


def test_inactive_account_cannot_authenticate(auth_app, auth_client):
    with auth_app.app_context():
        get_db().execute("UPDATE users SET status='inactive' WHERE user_id=1")
        get_db().commit()
    assert login(auth_client).status_code == 401


def test_logout_clears_session_and_records_audit(auth_app, auth_client):
    admin_login(auth_client)
    response = auth_client.post("/logout", data={"csrf_token": csrf_token(auth_client)})
    assert response.status_code == 302 and response.headers["Location"].endswith("/login")
    with auth_client.session_transaction() as session:
        assert "user_id" not in session
    with auth_app.app_context():
        assert get_db().execute("SELECT action FROM audit_logs ORDER BY log_id DESC LIMIT 1").fetchone()[0] == "LOGOUT_SUCCESS"


def test_session_timeout_is_thirty_minutes_and_expired_session_rejected(auth_app, auth_client):
    assert auth_app.config["PERMANENT_SESSION_LIFETIME"] == timedelta(minutes=30)
    admin_login(auth_client)
    auth_app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(seconds=-1)
    response = auth_client.get("/admin")
    assert response.status_code == 302 and response.headers["Location"].endswith("/login")


def test_authentication_required_for_protected_page_and_api(auth_client):
    assert auth_client.get("/home").status_code == 302
    response = auth_client.get("/api/admin/users")
    assert response.status_code == 401
    assert response.get_json()["error"] == "authentication_required"


@pytest.mark.parametrize("role", ["creator_admin", "standard_user"])
def test_non_system_admin_cannot_access_admin_pages_or_api(auth_app, auth_client, role):
    add_user(auth_app, name="Other", email=f"{role}@example.edu", role=role)
    response = login(auth_client, email=f"{role}@example.edu", password="User-Password-482!")
    assert response.status_code == 302 and response.headers["Location"].endswith("/home")
    assert auth_client.get("/admin/users").status_code == 403
    denied = auth_client.get("/api/admin/users")
    assert denied.status_code == 403
    assert denied.get_json()["error"] == "access_denied"


def test_admin_can_create_user_with_hashed_temporary_password_and_audit(auth_app, auth_client):
    admin_login(auth_client)
    response = auth_client.post(
        "/api/admin/users",
        json={"full_name": "New User", "email": "new.user@example.edu", "role": "creator_admin", "department": "COLCOMPS"},
        headers={"X-CSRFToken": csrf_token(auth_client)},
    )
    assert response.status_code == 201
    payload = response.get_json()
    assert "password_hash" not in payload["user"]
    temporary = payload["temporary_password"]
    assert temporary
    with auth_app.app_context():
        user = get_db().execute("SELECT * FROM users WHERE email='new.user@example.edu'").fetchone()
        actions = [row[0] for row in get_db().execute("SELECT action FROM audit_logs ORDER BY log_id")]
    assert user["role"] == "creator_admin" and user["must_change_password"] == 1
    assert check_password_hash(user["password_hash"], temporary)
    assert "USER_CREATED" in actions and "ROLE_ASSIGNED" in actions


def test_administrator_pages_render_and_html_create_flow_works(auth_client):
    admin_login(auth_client)
    dashboard = auth_client.get("/admin")
    user_page = auth_client.get("/admin/users")
    assert dashboard.status_code == 200 and b"Administration" in dashboard.data
    assert user_page.status_code == 200 and b"User management" in user_page.data
    created = auth_client.post(
        "/admin/users",
        data={
            "csrf_token": csrf_token(auth_client), "full_name": "Browser Created",
            "email": "browser-created@example.edu", "role": "standard_user", "department": "COLCOMPS",
        },
    )
    assert created.status_code == 200
    assert b"Account created" in created.data and b"Temporary password" in created.data


def test_admin_can_update_role_and_status_with_audit(auth_app, auth_client):
    user_id = add_user(auth_app, name="Standard", email="standard@example.edu")
    admin_login(auth_client)
    response = auth_client.patch(
        f"/api/admin/users/{user_id}", json={"role": "creator_admin", "status": "inactive"},
        headers={"X-CSRFToken": csrf_token(auth_client)},
    )
    assert response.status_code == 200
    assert response.get_json()["user"]["role"] == "creator_admin"
    assert response.get_json()["user"]["status"] == "inactive"
    with auth_app.app_context():
        actions = [row[0] for row in get_db().execute("SELECT action FROM audit_logs ORDER BY log_id")]
    assert "USER_ROLE_CHANGED" in actions and "USER_DEACTIVATED" in actions


def test_last_active_system_admin_cannot_be_demoted_or_deactivated(auth_app, auth_client):
    admin_login(auth_client)
    response = auth_client.patch(
        "/api/admin/users/1", json={"status": "inactive"},
        headers={"X-CSRFToken": csrf_token(auth_client)},
    )
    assert response.status_code == 400
    assert "last active" in response.get_json()["message"]


def test_admin_password_reset_requires_change_and_returns_password_once(auth_app, auth_client):
    user_id = add_user(auth_app, name="Reset User", email="reset@example.edu")
    admin_login(auth_client)
    response = auth_client.post(
        f"/api/admin/users/{user_id}/reset-password", json={},
        headers={"X-CSRFToken": csrf_token(auth_client)},
    )
    assert response.status_code == 200
    temporary = response.get_json()["temporary_password"]
    with auth_app.app_context():
        user = get_db().execute("SELECT * FROM users WHERE user_id=?", (user_id,)).fetchone()
    assert user["must_change_password"] == 1 and check_password_hash(user["password_hash"], temporary)
    auth_client.post("/logout", data={"csrf_token": csrf_token(auth_client)})
    assert login(auth_client, email="reset@example.edu", password=temporary).status_code == 302
    assert auth_client.get("/home").status_code == 302
    assert auth_client.get("/account/change-password").status_code == 200


def test_forced_password_change_blocks_application_until_changed(auth_app, auth_client):
    add_user(auth_app, name="First Login", email="first@example.edu", must_change=1)
    response = login(auth_client, email="first@example.edu", password="User-Password-482!")
    assert response.status_code == 302 and response.headers["Location"].endswith("/account/change-password")
    assert auth_client.get("/home").status_code == 302
    token = csrf_token(auth_client)
    changed = auth_client.post(
        "/account/change-password",
        data={"csrf_token": token, "new_password": "Changed-Password-915!", "confirm_password": "Changed-Password-915!"},
    )
    assert changed.status_code == 302 and changed.headers["Location"].endswith("/home")
    assert auth_client.get("/home").status_code == 200
    with auth_app.app_context():
        user = get_db().execute("SELECT must_change_password FROM users WHERE email='first@example.edu'").fetchone()
        event = get_db().execute("SELECT action FROM audit_logs ORDER BY log_id DESC LIMIT 1").fetchone()
    assert user[0] == 0 and event[0] == "PASSWORD_CHANGED"


def test_forced_system_admin_password_change_page_and_dashboard(auth_app, auth_client):
    add_user(
        auth_app, name="Initial Administrator", email="initial-admin@example.edu",
        role="system_admin", must_change=1,
    )

    response = login(
        auth_client, email="initial-admin@example.edu", password="User-Password-482!",
    )
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/account/change-password")

    page = auth_client.get("/account/change-password")
    assert page.status_code == 200
    assert b"Set a new password" in page.data

    changed = auth_client.post(
        "/account/change-password",
        data={
            "csrf_token": csrf_token(auth_client),
            "new_password": "Admin-Changed-Password-915!",
            "confirm_password": "Admin-Changed-Password-915!",
        },
    )
    assert changed.status_code == 302
    assert changed.headers["Location"].endswith("/admin")
    assert auth_client.get("/admin").status_code == 200

    with auth_app.app_context():
        user = get_db().execute(
            "SELECT role, must_change_password FROM users WHERE email=?",
            ("initial-admin@example.edu",),
        ).fetchone()
    assert tuple(user) == ("system_admin", 0)


def test_setup_command_created_admin_can_open_forced_password_page(initialized_app):
    temporary_password = "Lifecycle-Temporary-Password-482!"
    result = initialized_app.test_cli_runner().invoke(
        args=["create-admin"],
        input=(
            "Lifecycle Test Administrator\n"
            "lifecycle-admin@example.edu\n"
            f"{temporary_password}\n"
            f"{temporary_password}\n"
        ),
    )
    assert result.exit_code == 0, result.output

    client = initialized_app.test_client()
    token = csrf_token(client)
    login_response = client.post(
        "/login",
        data={
            "csrf_token": token,
            "email": "lifecycle-admin@example.edu",
            "password": temporary_password,
        },
    )
    assert login_response.status_code == 302
    assert login_response.headers["Location"].endswith("/account/change-password")

    page = client.get("/account/change-password")
    assert page.status_code == 200
    assert b"Set a new password" in page.data
    assert b"Traceback" not in page.data


def test_password_change_requires_current_password_for_normal_account(auth_app, auth_client):
    admin_login(auth_client)
    token = csrf_token(auth_client)
    response = auth_client.post(
        "/account/change-password", data={
            "csrf_token": token, "current_password": "wrong", "new_password": "Changed-Password-915!",
            "confirm_password": "Changed-Password-915!",
        },
    )
    assert response.status_code == 200
    assert b"current password is incorrect" in response.data.lower()


def test_csrf_is_enforced_for_login_and_user_management(auth_client):
    assert auth_client.post("/login", data={"email": "x@example.edu", "password": "x"}).status_code == 400


def test_system_admin_has_no_document_management_privileges(auth_app, auth_client):
    admin_login(auth_client)
    assert auth_client.get("/api/documents").status_code == 403
    assert auth_client.post(
        "/api/documents", headers={"X-CSRFToken": csrf_token(auth_client)},
    ).status_code == 403
    assert auth_client.get("/documents/upload").status_code == 403
    assert auth_client.post("/upload").status_code == 404
