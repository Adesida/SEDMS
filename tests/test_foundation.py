from concurrent.futures import ThreadPoolExecutor
import sqlite3
import secrets
from threading import Barrier
from pathlib import Path

import pytest
from flask import Flask
from werkzeug.security import check_password_hash

from app import create_app
from app.db import get_db
import app as app_package
import app.cli as cli_module
from config import Config


def test_application_factory_rejects_missing_secret_key(tmp_path):
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app(
            {
                "SECRET_KEY": "",
                "INSTANCE_PATH": tmp_path / "instance",
                "DATABASE_PATH": tmp_path / "database.sqlite3",
                "PRIVATE_UPLOAD_PATH": tmp_path / "private" / "uploads",
            }
        )


def test_application_factory_rejects_env_example_secret_placeholder(tmp_path):
    env_example = Path(__file__).resolve().parents[1] / ".env.example"
    placeholder = next(
        line.partition("=")[2]
        for line in env_example.read_text(encoding="utf-8").splitlines()
        if line.startswith("SECRET_KEY=")
    )
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app(
            {
                "SECRET_KEY": placeholder,
                "INSTANCE_PATH": tmp_path / "instance",
                "DATABASE_PATH": tmp_path / "database.sqlite3",
                "PRIVATE_UPLOAD_PATH": tmp_path / "private" / "uploads",
            }
        )


@pytest.mark.parametrize(
    "weak_secret",
    [
        "too-short",
        "a" * 48,
        "0123456789" * 4,
        "abcd" * 12,
        "development-secret-key-that-is-long-enough",
    ],
)
def test_application_factory_rejects_short_or_obviously_weak_secrets(tmp_path, weak_secret):
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app(
            {
                "SECRET_KEY": weak_secret,
                "INSTANCE_PATH": tmp_path / "instance",
                "DATABASE_PATH": tmp_path / "database.sqlite3",
                "PRIVATE_UPLOAD_PATH": tmp_path / "private" / "uploads",
            }
        )


def test_application_factory_accepts_generated_secret_key(tmp_path):
    generated_secret = secrets.token_urlsafe(48)
    test_app = create_app(
        {
            "SECRET_KEY": generated_secret,
            "INSTANCE_PATH": tmp_path / "instance",
            "DATABASE_PATH": tmp_path / "database.sqlite3",
            "PRIVATE_UPLOAD_PATH": tmp_path / "private" / "uploads",
        }
    )
    assert test_app.config["SECRET_KEY"] == generated_secret


def test_application_factory_creates_flask_app_with_csrf_protection(app):
    assert isinstance(app, Flask)
    assert "csrf" in app.extensions


def test_application_factory_rejects_storage_inside_static(app, tmp_path):
    unsafe_path = Path(app.static_folder) / "uploads"
    with pytest.raises(RuntimeError, match="outside Flask's publicly served static"):
        create_app(
            {
                "SECRET_KEY": secrets.token_urlsafe(48),
                "INSTANCE_PATH": tmp_path / "unsafe-instance",
                "DATABASE_PATH": tmp_path / "unsafe-instance" / "test.sqlite3",
                "PRIVATE_UPLOAD_PATH": unsafe_path,
            }
        )
    assert not unsafe_path.exists()


def test_database_initialization_creates_four_tables(initialized_app):
    with initialized_app.app_context():
        tables = {
            row["name"]
            for row in get_db().execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
            )
        }
    assert tables == {"users", "categories", "documents", "audit_logs"}


def test_default_categories_and_seeding_are_idempotent(initialized_app):
    runner = initialized_app.test_cli_runner()
    first = runner.invoke(args=["seed-categories"])
    assert first.exit_code == 0, first.output
    with initialized_app.app_context():
        names = [
            row["name"]
            for row in get_db().execute("SELECT name FROM categories ORDER BY category_id")
        ]
    assert names == ["Lecture Notes", "Administrative Circulars", "Timetables", "Past Questions"]
    assert "newly added: 0" in first.output


def test_foreign_keys_are_enabled_and_restrict_invalid_document_references(initialized_app):
    with initialized_app.app_context():
        connection = get_db()
        assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY constraint failed"):
            connection.execute(
                "INSERT INTO documents "
                "(title, author, category_id, owner_id, file_size, file_type, original_filename, storage_filename) "
                "VALUES ('Test', 'Author', 999, 999, 1, 'pdf', 'test.pdf', 'random.pdf')"
            )
        connection.rollback()


def test_document_file_size_database_constraint(initialized_app):
    with initialized_app.app_context():
        connection = get_db()
        category_id = connection.execute(
            "SELECT category_id FROM categories LIMIT 1"
        ).fetchone()[0]
        connection.execute(
            "INSERT INTO users (full_name, email, password_hash, role) VALUES (?, ?, ?, ?)",
            ("Owner", "owner@example.edu", "test-hash", "creator_admin"),
        )
        owner_id = connection.execute(
            "SELECT user_id FROM users WHERE email = ?", ("owner@example.edu",)
        ).fetchone()[0]
        connection.execute(
            "INSERT INTO documents "
            "(title, author, category_id, owner_id, file_size, file_type, original_filename, storage_filename) "
            "VALUES ('At limit', 'Author', ?, ?, 7000000, 'pdf', 'limit.pdf', 'at-limit.pdf')",
            (category_id, owner_id),
        )
        connection.commit()
        with pytest.raises(sqlite3.IntegrityError, match="CHECK constraint failed"):
            connection.execute(
                "INSERT INTO documents "
                "(title, author, category_id, owner_id, file_size, file_type, original_filename, storage_filename) "
                "VALUES ('Too large', 'Author', ?, ?, 7000001, 'pdf', 'large.pdf', 'large-random.pdf')",
                (category_id, owner_id),
            )
        connection.rollback()


def _create_admin(runner, suffix):
    return runner.invoke(
        args=["create-admin"],
        input=f"Admin {suffix}\nadmin{suffix}@example.edu\nTemporary-Password-{suffix}!\nTemporary-Password-{suffix}!\n",
    )


def test_initial_administrator_is_hashed_and_must_change_password(initialized_app):
    result = _create_admin(initialized_app.test_cli_runner(), "one")
    assert result.exit_code == 0, result.output
    with initialized_app.app_context():
        row = get_db().execute("SELECT * FROM users WHERE role = 'system_admin'").fetchone()
    assert row is not None
    assert row["password_hash"] != "Temporary-Password-one!"
    assert check_password_hash(row["password_hash"], "Temporary-Password-one!")
    assert row["must_change_password"] == 1
    with initialized_app.app_context():
        events = [
            tuple(event)
            for event in get_db().execute(
                "SELECT user_id, action, status FROM audit_logs ORDER BY log_id"
            )
        ]
    assert events == [(row["user_id"], "USER_CREATED", "SUCCESS"), (row["user_id"], "ROLE_ASSIGNED", "SUCCESS")]


def test_initial_administrator_command_refuses_a_second_admin(initialized_app):
    runner = initialized_app.test_cli_runner()
    assert _create_admin(runner, "first").exit_code == 0
    second = runner.invoke(args=["create-admin"])
    assert second.exit_code != 0
    assert "already exists" in second.output
    with initialized_app.app_context():
        count = get_db().execute(
            "SELECT count(*) FROM users WHERE role = 'system_admin'"
        ).fetchone()[0]
    assert count == 1


def test_concurrent_initial_administrator_setup_is_atomic(initialized_app, monkeypatch):
    database_path = initialized_app.config["DATABASE_PATH"]
    original_hash = cli_module.generate_password_hash
    hash_barrier = Barrier(2)

    def synchronized_hash(password, method):
        hash_barrier.wait(timeout=10)
        return original_hash(password, method=method)

    monkeypatch.setattr(cli_module, "generate_password_hash", synchronized_hash)

    def create_from_separate_connection(suffix):
        connection = sqlite3.connect(database_path, timeout=10)
        try:
            cli_module.create_initial_admin(
                connection,
                f"Concurrent Admin {suffix}",
                f"concurrent{suffix}@example.edu",
                f"Temporary-Password-{suffix}!",
            )
            return "created"
        except Exception as error:
            return str(error)
        finally:
            connection.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(create_from_separate_connection, ("a", "b")))

    assert results.count("created") == 1
    assert sum("already exists" in result for result in results) == 1
    with initialized_app.app_context():
        count = get_db().execute(
            "SELECT count(*) FROM users WHERE role = 'system_admin'"
        ).fetchone()[0]
    assert count == 1


def test_security_headers_are_present(client):
    response = client.get("/")
    assert response.status_code == 302
    response = client.get("/login")
    assert response.status_code == 200
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "SAMEORIGIN"
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert response.headers["Cache-Control"] == "no-store"


def test_production_configuration_forces_safe_defaults(tmp_path):
    app = create_app({
        "SECRET_KEY": secrets.token_urlsafe(48),
        "ENVIRONMENT": "production",
        "DEBUG": True,
        "TESTING": True,
        "TEMPLATES_AUTO_RELOAD": True,
        "SESSION_COOKIE_SECURE": False,
        "INSTANCE_PATH": tmp_path / "instance",
        "DATABASE_PATH": tmp_path / "database.sqlite3",
        "PRIVATE_UPLOAD_PATH": tmp_path / "private" / "uploads",
    })
    assert app.config["DEBUG"] is False
    assert app.config["TESTING"] is False
    assert app.config["TEMPLATES_AUTO_RELOAD"] is False
    assert app.config["SESSION_COOKIE_SECURE"] is True
    response = app.test_client().get("/login")
    assert response.status_code == 200
    assert "Strict-Transport-Security" in response.headers


def test_production_rejects_secret_available_only_from_dotenv(monkeypatch):
    monkeypatch.setattr(Config, "ENVIRONMENT", "production")
    monkeypatch.setattr(Config, "SECRET_KEY", secrets.token_urlsafe(48))
    monkeypatch.setattr(app_package, "PROCESS_SECRET_KEY", None)
    with pytest.raises(RuntimeError, match="process environment"):
        create_app()


def test_csrf_rejects_missing_token_and_accepts_valid_json_header(client):
    rejected = client.post("/_test/csrf-target", json={"action": "test"})
    assert rejected.status_code == 400

    token_response = client.get("/_test/csrf-token")
    token = token_response.get_json()["token"]
    accepted = client.post(
        "/_test/csrf-target",
        json={"action": "test"},
        headers={"X-CSRFToken": token},
    )
    assert accepted.status_code == 200
    assert accepted.get_json() == {"ok": True}
