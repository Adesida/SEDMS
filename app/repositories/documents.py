"""Parameterized queries for document metadata and category lookup."""


PUBLIC_COLUMNS = """
    d.document_id, d.title, d.author, d.description, d.keywords,
    d.category_id, c.name AS category_name, d.owner_id,
    u.full_name AS owner_name, d.file_size, d.file_type,
    d.original_filename, d.uploaded_at, d.updated_at
"""


def list_categories(connection):
    return connection.execute(
        "SELECT category_id, name FROM categories ORDER BY name COLLATE NOCASE"
    ).fetchall()


def list_documents(
    connection, *, role: str, owner_id: int, search: str = "",
    category_id: int | None = None, date_from: str | None = None,
    date_to_exclusive: str | None = None, sort: str = "newest",
    page: int = 1, page_size: int = 20,
):
    clauses = []
    parameters = []
    if role == "creator_admin":
        clauses.append("d.owner_id = ?")
        parameters.append(owner_id)
    if search:
        escaped = search.replace("!", "!!").replace("%", "!%").replace("_", "!_")
        clauses.append(
            "(d.title LIKE ? ESCAPE '!' OR d.author LIKE ? ESCAPE '!' "
            "OR d.keywords LIKE ? ESCAPE '!' OR d.description LIKE ? ESCAPE '!')"
        )
        parameters.extend([f"%{escaped}%"] * 4)
    if category_id is not None:
        clauses.append("d.category_id = ?")
        parameters.append(category_id)
    if date_from is not None:
        clauses.append("d.uploaded_at >= ?")
        parameters.append(date_from)
    if date_to_exclusive is not None:
        clauses.append("d.uploaded_at < ?")
        parameters.append(date_to_exclusive)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    order_by = {
        "newest": "d.uploaded_at DESC, d.document_id DESC",
        "oldest": "d.uploaded_at ASC, d.document_id ASC",
    }[sort]
    total = connection.execute(
        "SELECT count(*) FROM documents d" + where, parameters
    ).fetchone()[0]
    pages = max(1, (total + page_size - 1) // page_size)
    page = min(page, pages)
    rows = connection.execute(
        "SELECT " + PUBLIC_COLUMNS + " FROM documents d "
        "JOIN categories c ON c.category_id = d.category_id "
        "JOIN users u ON u.user_id = d.owner_id" + where +
        " ORDER BY " + order_by + " LIMIT ? OFFSET ?",
        [*parameters, page_size, (page - 1) * page_size],
    ).fetchall()
    return rows, total


def get_document(connection, document_id: int):
    return connection.execute(
        "SELECT " + PUBLIC_COLUMNS + ", d.storage_filename FROM documents d "
        "JOIN categories c ON c.category_id = d.category_id "
        "JOIN users u ON u.user_id = d.owner_id WHERE d.document_id = ?",
        (document_id,),
    ).fetchone()


def insert_document(
    connection, *, title, author, description, keywords, category_id,
    owner_id, file_size, file_type, original_filename, storage_filename,
):
    cursor = connection.execute(
        "INSERT INTO documents "
        "(title, author, description, keywords, category_id, owner_id, file_size, "
        "file_type, original_filename, storage_filename) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (title, author, description, keywords, category_id, owner_id, file_size,
         file_type, original_filename, storage_filename),
    )
    return cursor.lastrowid


def update_metadata(connection, document_id: int, owner_id: int, *, title, author, description, keywords, category_id):
    return connection.execute(
        "UPDATE documents SET title = ?, author = ?, description = ?, keywords = ?, "
        "category_id = ?, updated_at = datetime('now') "
        "WHERE document_id = ? AND owner_id = ?",
        (title, author, description, keywords, category_id, document_id, owner_id),
    ).rowcount


def update_file(connection, document_id: int, owner_id: int, *, file_size, file_type, original_filename, storage_filename):
    return connection.execute(
        "UPDATE documents SET file_size = ?, file_type = ?, original_filename = ?, "
        "storage_filename = ?, updated_at = datetime('now') "
        "WHERE document_id = ? AND owner_id = ?",
        (file_size, file_type, original_filename, storage_filename, document_id, owner_id),
    ).rowcount


def delete_document(connection, document_id: int, owner_id: int):
    return connection.execute(
        "DELETE FROM documents WHERE document_id = ? AND owner_id = ?",
        (document_id, owner_id),
    ).rowcount
