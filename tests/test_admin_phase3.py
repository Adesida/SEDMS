"""Phase 3 category administration and read-only audit viewer tests."""

import re
from datetime import date, timedelta

import pytest
from werkzeug.security import generate_password_hash

from app.db import get_db


@pytest.fixture
def admin_context(initialized_app):
    with initialized_app.app_context():
        connection = get_db()
        users = {}
        for role, name, email in (
            ("system_admin", "Phase Three Admin", "phase3-admin@example.edu"),
            ("creator_admin", "Creator Person", "creator.person@example.edu"),
            ("standard_user", "Reader Person", "reader.person@example.edu"),
        ):
            cursor = connection.execute(
                "INSERT INTO users (full_name, email, password_hash, role, status, must_change_password) "
                "VALUES (?, ?, ?, ?, 'active', 0)",
                (name, email, generate_password_hash("Phase3-Password-482!", method="pbkdf2:sha256:1000"), role),
            )
            users[role] = {"user_id": cursor.lastrowid, "name": name, "email": email}
        connection.commit()
    return initialized_app, users


def csrf(client, path="/login"):
    response = client.get(path)
    assert response.status_code == 200
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', response.get_data(as_text=True))
    assert match
    return match.group(1)


def login(app, email):
    client = app.test_client()
    token = csrf(client)
    response = client.post(
        "/login", data={"csrf_token": token, "email": email, "password": "Phase3-Password-482!"},
    )
    assert response.status_code == 302
    return client


def admin_client(context):
    app, users = context
    return login(app, users["system_admin"]["email"])


def test_admin_category_list_crud_and_audit_events(admin_context):
    app, users = admin_context
    client = admin_client(admin_context)
    listing = client.get("/api/admin/categories")
    assert listing.status_code == 200
    assert {category["name"] for category in listing.get_json()["categories"]} == {
        "Lecture Notes", "Administrative Circulars", "Timetables", "Past Questions",
    }
    token = csrf(client, "/admin/categories")
    created = client.post(
        "/api/admin/categories", json={"name": "  Research Papers  "}, headers={"X-CSRFToken": token},
    )
    assert created.status_code == 201
    category = created.get_json()["category"]
    assert category["name"] == "Research Papers"
    renamed = client.patch(
        f"/api/admin/categories/{category['category_id']}", json={"name": "Faculty Research"},
        headers={"X-CSRFToken": token},
    )
    assert renamed.status_code == 200 and renamed.get_json()["category"]["name"] == "Faculty Research"
    deleted = client.delete(f"/api/admin/categories/{category['category_id']}", headers={"X-CSRFToken": token})
    assert deleted.status_code == 200 and deleted.get_json()["deleted"] is True
    with app.app_context():
        events = [tuple(row) for row in get_db().execute(
            "SELECT action, status, user_id FROM audit_logs WHERE action LIKE 'CATEGORY_%' ORDER BY log_id",
        )]
    assert events == [
        ("CATEGORY_CREATED", "SUCCESS", users["system_admin"]["user_id"]),
        ("CATEGORY_RENAMED", "SUCCESS", users["system_admin"]["user_id"]),
        ("CATEGORY_DELETED", "SUCCESS", users["system_admin"]["user_id"]),
    ]


def test_admin_pages_render_navigation_loading_and_empty_states(admin_context):
    client = admin_client(admin_context)
    category_page = client.get("/admin/categories")
    audit_page = client.get("/admin/audit-logs")
    dashboard = client.get("/admin")
    assert category_page.status_code == 200
    assert b"category-loading" in category_page.data
    assert b"admin_categories.js" in category_page.data
    assert audit_page.status_code == 200 and b"Audit logs" in audit_page.data
    assert dashboard.status_code == 200
    for label in (b"Dashboard", b"User Management", b"Category Management", b"Audit Logs"):
        assert label in dashboard.data


@pytest.mark.parametrize("name", ["", "   ", "x" * 101])
def test_category_names_are_required_trimmed_and_limited(admin_context, name):
    client = admin_client(admin_context)
    response = client.post(
        "/api/admin/categories", json={"name": name},
        headers={"X-CSRFToken": csrf(client, "/admin/categories")},
    )
    assert response.status_code == 400


def test_category_names_are_case_insensitive_unique(admin_context):
    client = admin_client(admin_context)
    token = csrf(client, "/admin/categories")
    assert client.post("/api/admin/categories", json={"name": "Projects"}, headers={"X-CSRFToken": token}).status_code == 201
    duplicate = client.post(
        "/api/admin/categories", json={"name": " pRoJeCtS "}, headers={"X-CSRFToken": token},
    )
    assert duplicate.status_code == 409
    first = client.post(
        "/api/admin/categories", json={"name": "Café Projects"}, headers={"X-CSRFToken": token},
    )
    assert first.status_code == 201
    unicode_duplicate = client.post(
        "/api/admin/categories", json={"name": "CAFÉ PROJECTS"}, headers={"X-CSRFToken": token},
    )
    assert unicode_duplicate.status_code == 409


def test_invalid_category_ids_return_not_found(admin_context):
    client = admin_client(admin_context)
    token = csrf(client, "/admin/categories")
    assert client.patch("/api/admin/categories/999", json={"name": "Changed"}, headers={"X-CSRFToken": token}).status_code == 404
    assert client.delete("/api/admin/categories/999", headers={"X-CSRFToken": token}).status_code == 404


def test_category_in_use_cannot_be_deleted(admin_context):
    app, users = admin_context
    client = admin_client(admin_context)
    with app.app_context():
        category_id = get_db().execute("SELECT category_id FROM categories LIMIT 1").fetchone()[0]
        get_db().execute(
            "INSERT INTO documents (title, author, category_id, owner_id, file_size, file_type, original_filename, storage_filename) "
            "VALUES (?, ?, ?, ?, 1, 'pdf', 'kept.pdf', 'safe-private-name.pdf')",
            ("Retained record", "Researcher", category_id, users["creator_admin"]["user_id"]),
        )
        get_db().commit()
    response = client.delete(
        f"/api/admin/categories/{category_id}", headers={"X-CSRFToken": csrf(client, "/admin/categories")},
    )
    assert response.status_code == 409
    assert "reassign those documents" in response.get_json()["message"].lower()
    with app.app_context():
        assert get_db().execute("SELECT count(*) FROM categories WHERE category_id=?", (category_id,)).fetchone()[0] == 1
        category = get_db().execute("SELECT name FROM categories WHERE category_id=?", (category_id,)).fetchone()
        document = get_db().execute("SELECT title, category_id FROM documents WHERE title='Retained record'").fetchone()
        event = get_db().execute(
            "SELECT action, status, user_id, target FROM audit_logs ORDER BY log_id DESC LIMIT 1"
        ).fetchone()
    assert tuple(document) == ("Retained record", category_id)
    assert tuple(event) == (
        "CATEGORY_DELETE_BLOCKED", "BLOCKED", users["system_admin"]["user_id"],
        f"category:{category_id}:{category['name']}",
    )


def test_duplicate_category_create_and_rename_are_audited_without_mutations(admin_context):
    app, users = admin_context
    client = admin_client(admin_context)
    token = csrf(client, "/admin/categories")
    with app.app_context():
        before = [tuple(row) for row in get_db().execute(
            "SELECT category_id, name FROM categories ORDER BY category_id"
        )]
    duplicate_create = client.post(
        "/api/admin/categories", json={"name": "Lecture Notes"}, headers={"X-CSRFToken": token},
    )
    duplicate_rename = client.patch(
        "/api/admin/categories/3", json={"name": "Lecture Notes"}, headers={"X-CSRFToken": token},
    )
    assert duplicate_create.status_code == 409 and duplicate_rename.status_code == 409
    with app.app_context():
        after = [tuple(row) for row in get_db().execute(
            "SELECT category_id, name FROM categories ORDER BY category_id"
        )]
        events = [tuple(row) for row in get_db().execute(
            "SELECT action, status, user_id FROM audit_logs "
            "WHERE action IN ('CATEGORY_CREATE_FAILED', 'CATEGORY_RENAME_FAILED') ORDER BY log_id"
        )]
    assert after == before
    assert events == [
        ("CATEGORY_CREATE_FAILED", "FAILED", users["system_admin"]["user_id"]),
        ("CATEGORY_RENAME_FAILED", "FAILED", users["system_admin"]["user_id"]),
    ]


def test_category_validation_failures_are_audited_without_mutations(admin_context):
    app, users = admin_context
    client = admin_client(admin_context)
    token = csrf(client, "/admin/categories")
    with app.app_context():
        before = [tuple(row) for row in get_db().execute(
            "SELECT category_id, name FROM categories ORDER BY category_id"
        )]
    invalid_create = client.post(
        "/api/admin/categories", json={"name": "  "}, headers={"X-CSRFToken": token},
    )
    invalid_rename = client.patch(
        "/api/admin/categories/1", json={"name": "x" * 101}, headers={"X-CSRFToken": token},
    )
    assert invalid_create.status_code == 400 and invalid_rename.status_code == 400
    with app.app_context():
        after = [tuple(row) for row in get_db().execute(
            "SELECT category_id, name FROM categories ORDER BY category_id"
        )]
        events = [tuple(row) for row in get_db().execute(
            "SELECT action, status, user_id FROM audit_logs "
            "WHERE action IN ('CATEGORY_CREATE_FAILED', 'CATEGORY_RENAME_FAILED') ORDER BY log_id"
        )]
    assert after == before
    assert events == [
        ("CATEGORY_CREATE_FAILED", "FAILED", users["system_admin"]["user_id"]),
        ("CATEGORY_RENAME_FAILED", "FAILED", users["system_admin"]["user_id"]),
    ]


@pytest.mark.parametrize("role", ["creator_admin", "standard_user"])
def test_non_admins_receive_403_and_denials_are_audited(admin_context, role):
    app, users = admin_context
    client = login(app, users[role]["email"])
    token = csrf(client, "/documents")
    assert client.get("/admin/categories").status_code == 403
    assert client.get("/api/admin/categories").status_code == 403
    assert client.post(
        "/api/admin/categories", json={"name": "Forbidden"}, headers={"X-CSRFToken": token},
    ).status_code == 403
    assert client.get("/admin/audit-logs").status_code == 403
    assert client.get("/api/admin/audit-logs").status_code == 403
    with app.app_context():
        events = get_db().execute(
            "SELECT count(*) FROM audit_logs WHERE action='ADMIN_ACCESS_DENIED' AND status='BLOCKED' AND user_id=?",
            (users[role]["user_id"],),
        ).fetchone()[0]
    assert events == 5


def test_unauthenticated_audit_access_does_not_reveal_records_and_is_logged(admin_context):
    app, users = admin_context
    client = app.test_client()
    assert client.get("/admin/audit-logs").status_code == 302
    response = client.get("/api/admin/audit-logs")
    assert response.status_code == 401 and "events" not in response.get_json()
    with app.app_context():
        event = get_db().execute(
            "SELECT action, status, user_id, target FROM audit_logs ORDER BY log_id DESC LIMIT 1"
        ).fetchone()
    assert tuple(event) == ("ADMIN_ACCESS_DENIED", "BLOCKED", None, "/api/admin/audit-logs")


def test_category_mutations_require_valid_csrf_token(admin_context):
    client = admin_client(admin_context)
    assert client.post("/api/admin/categories", json={"name": "No Token"}).status_code == 400
    assert client.post(
        "/api/admin/categories", json={"name": "Bad Token"}, headers={"X-CSRFToken": "invalid"},
    ).status_code == 400
    with admin_context[0].app_context():
        category_id = get_db().execute("SELECT category_id FROM categories ORDER BY category_id LIMIT 1").fetchone()[0]
        assert get_db().execute("SELECT count(*) FROM categories WHERE name LIKE '%Token%'").fetchone()[0] == 0
    assert client.patch(f"/api/admin/categories/{category_id}", json={"name": "No Token"}).status_code == 400
    assert client.delete(
        f"/api/admin/categories/{category_id}", headers={"X-CSRFToken": "invalid"},
    ).status_code == 400


def _insert_event(app, *, user_id, user_identifier, action, status, timestamp, target="test-target", ip="127.0.0.1"):
    with app.app_context():
        get_db().execute(
            "INSERT INTO audit_logs (user_id, user_identifier, action, target, status, ip_address, occurred_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (user_id, user_identifier, action, target, status, ip, timestamp),
        )
        get_db().commit()
        return get_db().execute("SELECT last_insert_rowid()").fetchone()[0]


def test_audit_api_filters_by_action_status_user_date_and_combination(admin_context):
    app, users = admin_context
    day = date.today()
    first_id = _insert_event(
        app, user_id=users["creator_admin"]["user_id"], user_identifier=users["creator_admin"]["email"],
        action="REPORT_CREATED", status="SUCCESS", timestamp=f"{day.isoformat()} 12:00:00", target="report:one",
    )
    _insert_event(
        app, user_id=users["standard_user"]["user_id"], user_identifier=users["standard_user"]["email"],
        action="REPORT_CREATED", status="FAILED", timestamp=f"{day.isoformat()} 13:00:00",
    )
    _insert_event(
        app, user_id=users["creator_admin"]["user_id"], user_identifier=users["creator_admin"]["email"],
        action="REPORT_CREATED", status="SUCCESS", timestamp=f"{(day - timedelta(days=2)).isoformat()} 10:00:00",
    )
    client = admin_client(admin_context)
    params = {
        "action": "REPORT_CREATED", "status": "SUCCESS", "user": "creator.person",
        "date_from": day.isoformat(), "date_to": day.isoformat(),
    }
    response = client.get("/api/admin/audit-logs", query_string=params)
    assert response.status_code == 200
    payload = response.get_json()
    assert [event["log_id"] for event in payload["events"]] == [first_id]
    assert payload["events"][0]["target"] == "report:one"
    assert payload["events"][0]["actor_email"] == users["creator_admin"]["email"]
    assert payload["filters"]["action"] == "REPORT_CREATED"

    action_only = client.get("/api/admin/audit-logs?action=REPORT_CREATED").get_json()
    assert action_only["pagination"]["total"] == 3
    status_only = client.get("/api/admin/audit-logs?action=REPORT_CREATED&status=FAILED").get_json()
    assert status_only["pagination"]["total"] == 1
    actor_only = client.get("/api/admin/audit-logs?action=REPORT_CREATED&user=creator.person").get_json()
    assert actor_only["pagination"]["total"] == 2
    date_only = client.get(
        f"/api/admin/audit-logs?action=REPORT_CREATED&date_from={day.isoformat()}&date_to={day.isoformat()}"
    ).get_json()
    assert date_only["pagination"]["total"] == 2


def test_audit_pagination_clamps_values_and_preserves_filters_in_page_links(admin_context):
    app, users = admin_context
    with app.app_context():
        for index in range(30):
            get_db().execute(
                "INSERT INTO audit_logs (user_id, user_identifier, action, target, status, occurred_at) "
                "VALUES (?, ?, 'PAGINATION_TEST', ?, 'SUCCESS', datetime('now', ?))",
                (users["system_admin"]["user_id"], users["system_admin"]["email"], f"test:{index}", f"-{index} seconds"),
            )
        get_db().commit()
    client = admin_client(admin_context)
    first = client.get("/api/admin/audit-logs?action=PAGINATION_TEST&page_size=10&page=1").get_json()
    assert len(first["events"]) == 10
    assert first["pagination"] == {"page": 1, "pages": 3, "page_size": 10, "total": 30}
    clamped = client.get("/api/admin/audit-logs?page=bad&page_size=1000").get_json()
    assert clamped["pagination"]["page"] == 1
    assert clamped["pagination"]["page_size"] == 100
    page = client.get("/admin/audit-logs?action=PAGINATION_TEST&page_size=10&page=1")
    assert page.status_code == 200 and b"action=PAGINATION_TEST" in page.data


@pytest.mark.parametrize("query", [
    {"status": "OTHER"},
    {"date_from": "2026-02-31"},
    {"date_from": "2026-02-02", "date_to": "2026-02-01"},
])
def test_invalid_audit_filters_return_clear_validation_error(admin_context, query):
    client = admin_client(admin_context)
    response = client.get("/api/admin/audit-logs", query_string=query)
    assert response.status_code == 400
    assert response.get_json()["error"] == "invalid_audit_filter"


def test_audit_detail_is_read_only_and_does_not_log_page_views(admin_context):
    app, users = admin_context
    event_id = _insert_event(
        app, user_id=users["standard_user"]["user_id"], user_identifier=users["standard_user"]["email"],
        action="DETAIL_TEST", status="SUCCESS", timestamp="2026-01-01 00:00:00",
    )
    client = admin_client(admin_context)
    before = client.get("/api/admin/audit-logs").get_json()["pagination"]["total"]
    detail = client.get(f"/api/admin/audit-logs/{event_id}")
    assert detail.status_code == 200
    assert detail.get_json()["event"]["action"] == "DETAIL_TEST"
    assert client.get("/admin/audit-logs").status_code == 200
    assert client.post(
        "/api/admin/audit-logs", json={}, headers={"X-CSRFToken": csrf(client, "/admin/audit-logs")},
    ).status_code == 405
    assert client.delete(
        f"/api/admin/audit-logs/{event_id}", headers={"X-CSRFToken": csrf(client, "/admin/audit-logs")},
    ).status_code == 405
    after = client.get("/api/admin/audit-logs").get_json()["pagination"]["total"]
    assert after == before
