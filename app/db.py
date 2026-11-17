"""SQLite connection and initialization helpers."""

import sqlite3
from pathlib import Path

import click
from flask import current_app, g


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        database_path = Path(current_app.config["DATABASE_PATH"])
        database_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(database_path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        g.db = connection
    return g.db


def close_db(_error: BaseException | None = None) -> None:
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def initialize_database() -> None:
    schema_path = Path(current_app.root_path) / "schema.sql"
    connection = get_db()
    connection.executescript(schema_path.read_text(encoding="utf-8"))
    connection.commit()


def seed_categories() -> int:
    defaults = (
        "Lecture Notes",
        "Administrative Circulars",
        "Timetables",
        "Past Questions",
    )
    connection = get_db()
    before = connection.total_changes
    connection.executemany(
        "INSERT OR IGNORE INTO categories (name) VALUES (?)",
        ((name,) for name in defaults),
    )
    connection.commit()
    return connection.total_changes - before


def init_app(app) -> None:
    app.teardown_appcontext(close_db)
