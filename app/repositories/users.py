"""Parameterized SQL operations for user records."""


def get_user_by_email(connection, email: str):
    return connection.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()


def get_user_by_id(connection, user_id: int):
    return connection.execute("SELECT * FROM users WHERE user_id = ?", (user_id,)).fetchone()


def list_users(connection):
    return connection.execute(
        "SELECT user_id, full_name, email, role, department, status, must_change_password, "
        "failed_login_count, locked_until, created_at FROM users ORDER BY full_name COLLATE NOCASE, user_id"
    ).fetchall()


def record_login_failure(connection, user_id: int, count: int, locked_until: str | None) -> None:
    connection.execute(
        "UPDATE users SET failed_login_count = ?, locked_until = ? WHERE user_id = ?",
        (count, locked_until, user_id),
    )


def record_login_success(connection, user_id: int) -> None:
    connection.execute(
        "UPDATE users SET failed_login_count = 0, locked_until = NULL WHERE user_id = ?",
        (user_id,),
    )


def insert_user(connection, *, full_name, email, password_hash, role, department):
    cursor = connection.execute(
        "INSERT INTO users (full_name, email, password_hash, role, department, status, must_change_password) "
        "VALUES (?, ?, ?, ?, ?, 'active', 1)",
        (full_name, email, password_hash, role, department),
    )
    return cursor.lastrowid


def update_user(connection, user_id: int, *, full_name, role, department, status) -> None:
    connection.execute(
        "UPDATE users SET full_name = ?, role = ?, department = ?, status = ? WHERE user_id = ?",
        (full_name, role, department, status, user_id),
    )


def update_password(connection, user_id: int, password_hash: str, must_change: bool) -> None:
    connection.execute(
        "UPDATE users SET password_hash = ?, must_change_password = ?, "
        "failed_login_count = 0, locked_until = NULL WHERE user_id = ?",
        (password_hash, int(must_change), user_id),
    )
