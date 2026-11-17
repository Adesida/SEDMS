"""Parameterized document-category queries."""


def list_categories(connection):
    return connection.execute(
        "SELECT category_id, name FROM categories ORDER BY name COLLATE NOCASE, category_id"
    ).fetchall()


def get_category(connection, category_id: int):
    return connection.execute(
        "SELECT category_id, name FROM categories WHERE category_id = ?", (category_id,)
    ).fetchone()


def insert_category(connection, name: str) -> int:
    cursor = connection.execute("INSERT INTO categories (name) VALUES (?)", (name,))
    return cursor.lastrowid


def rename_category(connection, category_id: int, name: str) -> int:
    return connection.execute(
        "UPDATE categories SET name = ? WHERE category_id = ?", (name, category_id)
    ).rowcount


def category_document_count(connection, category_id: int) -> int:
    return connection.execute(
        "SELECT count(*) FROM documents WHERE category_id = ?", (category_id,)
    ).fetchone()[0]


def delete_category(connection, category_id: int) -> int:
    return connection.execute("DELETE FROM categories WHERE category_id = ?", (category_id,)).rowcount
