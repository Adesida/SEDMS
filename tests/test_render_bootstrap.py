import pytest
from click import ClickException
from werkzeug.security import check_password_hash

from app.cli import BOOTSTRAP_ADMIN_ENV, create_initial_admin
from app.db import get_db, initialize_database, seed_categories
from render_start import configure_render_defaults, prepare_database, serve_app


TEST_BOOTSTRAP_PASSWORD = "Render-Demo-Temp-Password-492!"


def bootstrap_values(*, suffix="one", password=TEST_BOOTSTRAP_PASSWORD):
    return {
        BOOTSTRAP_ADMIN_ENV[0]: "Render Demo Administrator",
        BOOTSTRAP_ADMIN_ENV[1]: f"render-admin-{suffix}@example.test",
        BOOTSTRAP_ADMIN_ENV[2]: password,
    }


def test_render_defaults_point_to_ephemeral_private_paths():
    values = {}
    configure_render_defaults(values)

    assert values["SEDMS_ENV"] == "production"
    assert values["SESSION_COOKIE_SECURE"] == "true"
    assert values["SEDMS_INSTANCE_PATH"] == "/tmp/sedms"
    assert values["SEDMS_DATABASE"] == "/tmp/sedms/sedms.sqlite3"
    assert values["SEDMS_UPLOAD_FOLDER"] == "/tmp/sedms/uploads"
    assert "SECRET_KEY" not in values


def test_waitress_binds_to_render_port_and_all_interfaces():
    calls = []

    def fake_server(app, **kwargs):
        calls.append((app, kwargs))

    app = object()
    serve_app(app, {"PORT": "12345"}, fake_server)

    assert calls == [(app, {"host": "0.0.0.0", "port": 12345})]


def test_fresh_database_initializes_categories_and_provisions_forced_change_admin(app, capsys):
    credentials = bootstrap_values()

    initialized, admin_created = prepare_database(app, credentials)

    assert initialized is True
    assert admin_created is True
    with app.app_context():
        connection = get_db()
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        categories = connection.execute("SELECT name FROM categories ORDER BY name").fetchall()
        admin = connection.execute(
            "SELECT email, password_hash, must_change_password FROM users "
            "WHERE role='system_admin'"
        ).fetchone()
        audit_actions = [
            row[0] for row in connection.execute(
                "SELECT action FROM audit_logs ORDER BY log_id"
            ).fetchall()
        ]

    assert {"users", "categories", "documents", "audit_logs"}.issubset(tables)
    assert len(categories) == 4
    assert admin["email"] == "render-admin-one@example.test"
    assert admin["must_change_password"] == 1
    assert check_password_hash(admin["password_hash"], TEST_BOOTSTRAP_PASSWORD)
    assert "USER_CREATED" in audit_actions
    assert "ROLE_ASSIGNED" in audit_actions
    assert credentials == {}

    output = capsys.readouterr().out
    assert TEST_BOOTSTRAP_PASSWORD not in output
    assert "render-admin-one@example.test" not in output


def test_existing_database_is_preserved_and_bootstrap_cannot_add_second_admin(app):
    first_credentials = bootstrap_values()
    with app.app_context():
        initialize_database()
        seed_categories()
        create_initial_admin(
            get_db(),
            "Existing Demonstration Administrator",
            "existing-admin@example.test",
            "Existing-Admin-Password-592!",
        )
        get_db().execute("INSERT INTO categories (name) VALUES (?)", ("Preserve This Category",))
        get_db().commit()
        before_admins = [
            tuple(row) for row in get_db().execute(
                "SELECT user_id, email, password_hash, must_change_password "
                "FROM users WHERE role='system_admin' ORDER BY user_id"
            ).fetchall()
        ]
        before_categories = [
            row[0] for row in get_db().execute(
                "SELECT name FROM categories ORDER BY name"
            ).fetchall()
        ]
        before_audit_count = get_db().execute(
            "SELECT count(*) FROM audit_logs"
        ).fetchone()[0]

    initialized, admin_created = prepare_database(app, first_credentials)

    with app.app_context():
        after_admins = [
            tuple(row) for row in get_db().execute(
                "SELECT user_id, email, password_hash, must_change_password "
                "FROM users WHERE role='system_admin' ORDER BY user_id"
            ).fetchall()
        ]
        after_categories = [
            row[0] for row in get_db().execute(
                "SELECT name FROM categories ORDER BY name"
            ).fetchall()
        ]
        after_audit_count = get_db().execute(
            "SELECT count(*) FROM audit_logs"
        ).fetchone()[0]

    assert initialized is False
    assert admin_created is False
    assert after_admins == before_admins
    assert after_categories == before_categories
    assert "Preserve This Category" in after_categories
    assert after_audit_count == before_audit_count
    assert first_credentials == {}


def test_existing_schema_without_admin_can_be_bootstrapped_without_reinitializing(app):
    with app.app_context():
        initialize_database()
        seed_categories()
        get_db().execute("INSERT INTO categories (name) VALUES (?)", ("Existing Schema Sentinel",))
        get_db().commit()

    initialized, admin_created = prepare_database(app, bootstrap_values())

    with app.app_context():
        sentinel = get_db().execute(
            "SELECT 1 FROM categories WHERE name=?", ("Existing Schema Sentinel",)
        ).fetchone()
        admin_count = get_db().execute(
            "SELECT count(*) FROM users WHERE role='system_admin'"
        ).fetchone()[0]
    assert initialized is False
    assert admin_created is True
    assert sentinel is not None
    assert admin_count == 1


def test_missing_bootstrap_credentials_fails_closed_without_exposing_any_values(app, capsys):
    with pytest.raises(ClickException, match="Initial administrator provisioning requires"):
        prepare_database(app, {})

    with app.app_context():
        assert get_db().execute("SELECT count(*) FROM categories").fetchone()[0] == 4
        assert get_db().execute("SELECT count(*) FROM users").fetchone()[0] == 0

    assert TEST_BOOTSTRAP_PASSWORD not in capsys.readouterr().out
