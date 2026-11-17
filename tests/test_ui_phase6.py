"""Phase 6 presentation and role-aware navigation regression checks."""

import re

from werkzeug.security import generate_password_hash

from app.db import get_db
from app.services.auth_service import PASSWORD_HASH_METHOD


def _add_account(app, name, role):
    email = f"{role}@example.edu"
    with app.app_context():
        get_db().execute(
            "INSERT INTO users (full_name, email, password_hash, role, status, must_change_password) "
            "VALUES (?, ?, ?, ?, 'active', 0)",
            (name, email, generate_password_hash("Visual-Test-Password-482!", method=PASSWORD_HASH_METHOD), role),
        )
        get_db().commit()
    return email


def _sign_in(client, email):
    page = client.get("/login")
    assert page.status_code == 200
    token = re.search(r'<meta name="csrf-token" content="([^"]+)"', page.get_data(as_text=True)).group(1)
    return client.post("/login", data={"csrf_token": token, "email": email, "password": "Visual-Test-Password-482!"})


def test_base_template_has_accessible_navigation_and_responsive_assets(initialized_app):
    email = _add_account(initialized_app, "Creator", "creator_admin")
    client = initialized_app.test_client()
    response = client.get("/login")
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert 'href="#main-content"' in html
    token = re.search(r'<meta name="csrf-token" content="([^"]+)"', html).group(1)
    failed = client.post("/login", data={"csrf_token": token, "email": email, "password": "incorrect"})
    assert failed.status_code == 401
    assert 'role="alert"' in failed.get_data(as_text=True)
    assert _sign_in(client, email).status_code == 302
    response = client.get("/my-uploads")
    html = response.get_data(as_text=True)
    assert 'id="main-content" tabindex="-1"' in html
    assert 'name="viewport"' in html
    assert 'aria-controls="primary-navigation"' in html
    assert "navigation.js" in html


def test_creator_navigation_is_scoped_and_marks_active_page(initialized_app):
    email = _add_account(initialized_app, "Creator", "creator_admin")
    client = initialized_app.test_client()
    assert _sign_in(client, email).status_code == 302
    response = client.get("/my-uploads")
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert 'href="/documents"' in html
    assert 'href="/my-uploads" aria-current="page"' in html
    assert "User Management" not in html
    assert "Audit Logs" not in html


def test_standard_user_navigation_is_read_only_and_role_appropriate(initialized_app):
    email = _add_account(initialized_app, "Reader", "standard_user")
    client = initialized_app.test_client()
    assert _sign_in(client, email).status_code == 302
    response = client.get("/documents")
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert 'href="/documents" aria-current="page"' in html
    assert "My Uploads" not in html
    assert "Category Management" not in html


def test_system_admin_navigation_has_admin_pages_and_no_document_links(initialized_app):
    email = _add_account(initialized_app, "Administrator", "system_admin")
    client = initialized_app.test_client()
    assert _sign_in(client, email).status_code == 302
    response = client.get("/admin")
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert 'href="/admin" aria-current="page"' in html
    assert "User Management" in html
    assert "Category Management" in html
    assert "Audit Logs" in html
    assert 'href="/documents"' not in html
    assert "My Uploads" not in html


def test_shared_styles_include_mobile_breakpoints_focus_and_reduced_motion(initialized_app):
    css = initialized_app.test_client().get("/static/css/site.css").get_data(as_text=True)
    assert "@media (max-width: 680px)" in css
    assert ".table-wrap {" in css and "overflow-x: auto" in css
    assert ":focus-visible" in css
    assert "prefers-reduced-motion" in css
    assert ".pdf-preview" in css
