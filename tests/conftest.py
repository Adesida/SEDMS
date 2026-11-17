import secrets

import pytest
from flask import jsonify
from flask_wtf.csrf import generate_csrf

from app import create_app


@pytest.fixture
def app(tmp_path):
    test_app = create_app(
        {
            "TESTING": True,
            "SECRET_KEY": secrets.token_urlsafe(48),
            "INSTANCE_PATH": tmp_path / "instance",
            "DATABASE_PATH": tmp_path / "database" / "test.sqlite3",
            "PRIVATE_UPLOAD_PATH": tmp_path / "private" / "uploads",
            "WTF_CSRF_ENABLED": True,
        }
    )

    @test_app.get("/_test/csrf-token")
    def test_csrf_token():
        return jsonify(token=generate_csrf())

    @test_app.post("/_test/csrf-target")
    def test_csrf_target():
        return jsonify(ok=True)

    return test_app


@pytest.fixture
def initialized_app(app):
    result = app.test_cli_runner().invoke(args=["init-db"])
    assert result.exit_code == 0, result.output
    return app


@pytest.fixture
def client(app):
    return app.test_client()
