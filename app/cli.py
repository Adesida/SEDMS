"""Operational setup commands. No default administrator credentials exist."""

import os
import re
import sqlite3

import click
from flask import current_app
from werkzeug.security import generate_password_hash

from .db import get_db, initialize_database, seed_categories
from .repositories.audit import add_audit_event
from .services.auth_service import validate_password

EMAIL_PATTERN = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
BOOTSTRAP_ADMIN_ENV = (
    "SEDMS_BOOTSTRAP_ADMIN_NAME",
    "SEDMS_BOOTSTRAP_ADMIN_EMAIL",
    "SEDMS_BOOTSTRAP_ADMIN_PASSWORD",
)


def create_initial_admin(connection, full_name: str, email: str, password: str) -> None:
    """Atomically insert the initial administrator after acquiring a write lock."""
    password_hash = generate_password_hash(password, method="pbkdf2:sha256:600000")
    try:
        connection.execute("BEGIN IMMEDIATE")
        existing = connection.execute(
            "SELECT 1 FROM users WHERE role = 'system_admin' LIMIT 1"
        ).fetchone()
        if existing:
            raise click.ClickException(
                "A System Administrator already exists; initial setup will not create another."
            )
        cursor = connection.execute(
            "INSERT INTO users (full_name, email, password_hash, role, must_change_password) "
            "VALUES (?, ?, ?, 'system_admin', 1)",
            (full_name, email, password_hash),
        )
        user_id = cursor.lastrowid
        # Bootstrap has no pre-existing actor or HTTP client address; attribute
        # the setup events to the account being initialized and leave IP null.
        add_audit_event(
            connection, action="USER_CREATED", status="SUCCESS", ip_address=None,
            user_id=user_id, target=f"user:{user_id}", user_identifier=email,
        )
        add_audit_event(
            connection, action="ROLE_ASSIGNED", status="SUCCESS", ip_address=None,
            user_id=user_id, target=f"user:{user_id}:system_admin", user_identifier=email,
        )
        connection.commit()
    except sqlite3.IntegrityError as error:
        connection.rollback()
        raise click.ClickException("That email address is already in use.") from error
    except Exception:
        connection.rollback()
        raise


def provision_initial_admin_from_environment(connection, environ=None) -> bool:
    """Provision one first admin from secrets without ever echoing credentials.

    The database's System Administrator record is the one-use guard. If one
    already exists, these values are ignored and removed from this process.
    """
    values = os.environ if environ is None else environ
    try:
        existing = connection.execute(
            "SELECT 1 FROM users WHERE role = 'system_admin' LIMIT 1"
        ).fetchone()
        if existing:
            return False

        full_name = (values.get(BOOTSTRAP_ADMIN_ENV[0]) or "").strip()
        email = (values.get(BOOTSTRAP_ADMIN_ENV[1]) or "").strip()
        password = values.get(BOOTSTRAP_ADMIN_ENV[2]) or ""
        if not full_name or not EMAIL_PATTERN.fullmatch(email):
            raise click.ClickException(
                "Initial administrator provisioning requires a name and valid email in the Render bootstrap settings."
            )
        password_error = validate_password(password)
        if password_error:
            raise click.ClickException(
                "The Render bootstrap administrator password does not meet the password length requirements."
            )

        create_initial_admin(connection, full_name, email, password)
        return True
    finally:
        # Keep bootstrap secrets out of the long-running Waitress process.
        for key in BOOTSTRAP_ADMIN_ENV:
            values.pop(key, None)


def register_commands(app) -> None:
    @app.cli.command("init-db")
    def init_db_command():
        """Create the database tables and seed the four default categories."""
        initialize_database()
        added = seed_categories()
        click.echo(f"Database initialized at {current_app.config['DATABASE_PATH']}")
        click.echo(f"Default categories present (newly added: {added}).")

    @app.cli.command("seed-categories")
    def seed_categories_command():
        """Add any missing default categories; safe to rerun."""
        added = seed_categories()
        click.echo(f"Default categories present (newly added: {added}).")

    @app.cli.command("create-admin")
    def create_admin_command():
        """Securely create the first System Administrator interactively."""
        connection = get_db()
        try:
            existing = connection.execute(
                "SELECT 1 FROM users WHERE role = 'system_admin' LIMIT 1"
            ).fetchone()
        except sqlite3.OperationalError as error:
            if "no such table" in str(error).lower():
                raise click.ClickException("Run `flask --app run.py init-db` first.") from error
            raise
        if existing:
            raise click.ClickException(
                "A System Administrator already exists; initial setup will not create another."
            )

        full_name = click.prompt("Administrator full name").strip()
        if not full_name:
            raise click.ClickException("Full name cannot be empty.")
        email = click.prompt("Administrator email").strip()
        if not EMAIL_PATTERN.fullmatch(email):
            raise click.ClickException("Enter a valid email address.")
        password = click.prompt("Temporary password (hidden)", hide_input=True, confirmation_prompt=True)
        if len(password) < 10:
            raise click.ClickException("Temporary password must contain at least 10 characters.")

        try:
            # A second check under BEGIN IMMEDIATE in this helper closes the race
            # between the quick pre-prompt check and concurrent setup processes.
            create_initial_admin(connection, full_name, email, password)
        except click.ClickException:
            raise
        click.echo("Initial System Administrator created. The account must change its password at next login.")
