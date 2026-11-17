"""Render Free entrypoint for the existing Flask/SQLite application.

Local development continues to use ``python run.py``. This entrypoint uses
ephemeral writable storage and Waitress, and only initializes a database file
when that file does not already exist.
"""

import os
import sys
from pathlib import Path


def configure_render_defaults(environ=None) -> None:
    """Set Render-only defaults before importing the application factory."""
    values = os.environ if environ is None else environ
    values["SEDMS_ENV"] = "production"
    values["SESSION_COOKIE_SECURE"] = "true"
    values.setdefault("SEDMS_INSTANCE_PATH", "/tmp/sedms")
    values.setdefault("SEDMS_DATABASE", "/tmp/sedms/sedms.sqlite3")
    values.setdefault("SEDMS_UPLOAD_FOLDER", "/tmp/sedms/uploads")


def prepare_database(app, environ=None) -> tuple[bool, bool]:
    """Initialize a missing demo DB and provision its first admin if needed.

    Returns ``(database_initialized, administrator_created)``. An existing
    database is never reinitialized; an existing admin prevents reprovisioning.
    """
    # Importing the helpers here keeps local ``run.py`` startup independent of
    # this Render-only entrypoint.
    from app.cli import provision_initial_admin_from_environment
    from app.db import get_db, initialize_database, seed_categories

    database_path = Path(app.config["DATABASE_PATH"])
    if database_path.exists() and not database_path.is_file():
        raise RuntimeError("Configured SQLite path exists but is not a file.")

    database_initialized = not database_path.exists()
    if database_initialized:
        print(
            "No SQLite database file was found; initializing a new Render demo database. "
            "Free-tier filesystem resets can cause this message and data loss.",
            flush=True,
        )

    with app.app_context():
        if database_initialized:
            initialize_database()
            seed_categories()
        admin_created = provision_initial_admin_from_environment(get_db(), environ)

    if admin_created:
        print(
            "Initial System Administrator provisioned; password change is required at first login.",
            flush=True,
        )
    return database_initialized, admin_created


def serve_app(app, environ=None, server=None) -> None:
    """Serve the factory-created app on Render's assigned port with Waitress."""
    values = os.environ if environ is None else environ
    raw_port = values.get("PORT", "10000")
    port = int(raw_port)
    if not 1 <= port <= 65535:
        raise ValueError("PORT must be a valid TCP port.")
    if server is None:
        from waitress import serve as server
    server(app, host="0.0.0.0", port=port)


def main() -> int:
    configure_render_defaults()
    try:
        from app import create_app

        app = create_app()
        prepare_database(app)
    except Exception as exc:
        # Do not include exception text here: startup failures must not echo
        # environment values supplied for first-admin provisioning.
        print(
            f"SEDMS Render startup aborted ({type(exc).__name__}); "
            "check the non-secret configuration and SQLite state.",
            file=sys.stderr,
            flush=True,
        )
        return 1

    try:
        serve_app(app)
    except Exception as exc:
        print(
            f"SEDMS Waitress startup failed ({type(exc).__name__}).",
            file=sys.stderr,
            flush=True,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
