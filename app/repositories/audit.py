"""Append-only audit log writes."""


def add_audit_event(
    connection,
    *,
    action: str,
    status: str,
    ip_address: str | None,
    user_id: int | None = None,
    user_identifier: str | None = None,
    target: str | None = None,
) -> None:
    connection.execute(
        "INSERT INTO audit_logs (user_id, user_identifier, action, target, status, ip_address) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (user_id, user_identifier, action, target, status, ip_address),
    )


def list_actions(connection):
    return connection.execute(
        "SELECT DISTINCT action FROM audit_logs ORDER BY action COLLATE NOCASE"
    ).fetchall()


def list_audit_events(
    connection, *, action=None, status=None, actor=None, date_from=None,
    date_before=None, limit=25, offset=0,
):
    clauses = []
    parameters = []
    if action:
        clauses.append("a.action = ?")
        parameters.append(action)
    if status:
        clauses.append("a.status = ?")
        parameters.append(status)
    if actor:
        escaped = actor.replace("!", "!!").replace("%", "!%").replace("_", "!_")
        clauses.append(
            "(COALESCE(u.full_name, '') LIKE ? ESCAPE '!' "
            "OR COALESCE(a.user_identifier, '') LIKE ? ESCAPE '!')"
        )
        parameters.extend((f"%{escaped}%", f"%{escaped}%"))
    if date_from:
        clauses.append("a.occurred_at >= ?")
        parameters.append(date_from)
    if date_before:
        clauses.append("a.occurred_at < ?")
        parameters.append(date_before)
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    total = connection.execute(
        "SELECT count(*) FROM audit_logs a LEFT JOIN users u ON u.user_id = a.user_id" + where,
        parameters,
    ).fetchone()[0]
    rows = connection.execute(
        "SELECT a.log_id, a.occurred_at, a.user_id, a.user_identifier, "
        "COALESCE(u.full_name, a.user_identifier, 'System') AS actor_name, "
        "u.email AS actor_email, a.action, a.target, a.status, a.ip_address "
        "FROM audit_logs a LEFT JOIN users u ON u.user_id = a.user_id" + where +
        " ORDER BY a.occurred_at DESC, a.log_id DESC LIMIT ? OFFSET ?",
        [*parameters, limit, offset],
    ).fetchall()
    return rows, total


def get_audit_event(connection, log_id: int):
    return connection.execute(
        "SELECT a.log_id, a.occurred_at, a.user_id, a.user_identifier, "
        "COALESCE(u.full_name, a.user_identifier, 'System') AS actor_name, "
        "u.email AS actor_email, a.action, a.target, a.status, a.ip_address "
        "FROM audit_logs a LEFT JOIN users u ON u.user_id = a.user_id WHERE a.log_id = ?",
        (log_id,),
    ).fetchone()
