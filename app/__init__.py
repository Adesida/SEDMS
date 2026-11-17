"""SEDMS application factory."""

from pathlib import Path

from flask import Flask, g, redirect, render_template, session, url_for
from flask_wtf.csrf import CSRFProtect

from config import PROCESS_SECRET_KEY, Config, is_acceptable_secret_key

csrf = CSRFProtect()


def _validate_private_storage(app: Flask) -> Path:
    static_root = Path(app.static_folder).resolve()
    private_root = Path(app.config["PRIVATE_UPLOAD_PATH"]).expanduser().resolve()
    try:
        private_root.relative_to(static_root)
    except ValueError:
        return private_root
    raise RuntimeError(
        "PRIVATE_UPLOAD_PATH must resolve outside Flask's publicly served static directory."
    )


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    # Keep production safety defaults even if a local override accidentally
    # carries development values into the deployment configuration.
    if str(app.config.get("ENVIRONMENT", "")).strip().lower() == "production":
        app.config.update(
            DEBUG=False,
            TESTING=False,
            TEMPLATES_AUTO_RELOAD=False,
            SESSION_COOKIE_SECURE=True,
        )
        if test_config is None and not is_acceptable_secret_key(PROCESS_SECRET_KEY):
            raise RuntimeError(
                "Production requires a valid SECRET_KEY supplied by the process environment or secret manager."
            )

    secret_key = app.config.get("SECRET_KEY")
    if not is_acceptable_secret_key(secret_key):
        raise RuntimeError(
            "Set SECRET_KEY to a private, non-placeholder value of at least 32 characters. "
            "See README.md for Windows setup instructions."
        )

    private_upload_path = _validate_private_storage(app)
    app.config["PRIVATE_UPLOAD_PATH"] = private_upload_path
    Path(app.config["INSTANCE_PATH"]).mkdir(parents=True, exist_ok=True)
    private_upload_path.mkdir(parents=True, exist_ok=True)
    from . import db
    from .admin import admin_bp
    from .api.documents import documents_api
    from .auth import auth_bp, load_current_user
    from .cli import register_commands
    from .documents import documents_bp
    from .security.proxy import get_client_ip

    db.init_app(app)
    csrf.init_app(app)
    register_commands(app)
    app.register_blueprint(auth_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(documents_bp)
    app.register_blueprint(documents_api)

    @app.before_request
    def apply_session_lifetime():
        # A refreshed permanent session expires after 30 minutes of inactivity.
        session.permanent = True
        load_current_user()

    @app.get("/")
    def home():
        user = g.get("current_user")
        if user is None:
            return redirect(url_for("auth.login"))
        if user["must_change_password"]:
            return redirect(url_for("auth.change_password_page"))
        if user["role"] == "system_admin":
            return redirect(url_for("admin.dashboard"))
        return redirect(url_for("user_home"))

    from .security.decorators import login_required

    @app.get("/home")
    @login_required()
    def user_home():
        return render_template("user_home.html")

    @app.context_processor
    def inject_user_context():
        return {"current_user": g.get("current_user")}

    @app.errorhandler(403)
    def forbidden(_error):
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found(_error):
        return render_template("errors/404.html"), 404

    @app.errorhandler(413)
    def request_too_large(_error):
        from flask import jsonify, request

        user = g.get("current_user")
        if user and user.get("role") == "creator_admin" and request.endpoint in {
            "documents.upload_page", "documents.replace_page",
            "documents_api.upload_document_api", "documents_api.replace_document_api",
        }:
            from .services.document_service import record_rejected_upload

            record_rejected_upload(user, action="DOCUMENT_UPLOAD_REJECTED", target="request")
        if request.path.startswith("/api/"):
            return jsonify(error="request_too_large", message="The uploaded request exceeds the server limit."), 413
        return render_template("errors/413.html"), 413

    @app.errorhandler(500)
    def internal_error(_error):
        from flask import jsonify, request

        db.close_db()
        if request.path.startswith("/api/"):
            return jsonify(
                error="internal_server_error",
                message="The request could not be completed. Please try again later.",
            ), 500
        return render_template("errors/500.html"), 500

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; object-src 'none'; base-uri 'self'; "
            "frame-ancestors 'self'; frame-src 'self'; form-action 'self'",
        )
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("Cache-Control", "no-store")
        if app.config["ENVIRONMENT"] == "production":
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

    # Expose the carefully configured resolver for future audit services.
    app.extensions["sedms_get_client_ip"] = get_client_ip
    return app
