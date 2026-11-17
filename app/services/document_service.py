"""Document validation, private storage, owner checks, persistence, and audit."""

from datetime import date, datetime, timedelta, timezone
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile
from uuid import uuid4

from flask import current_app
from werkzeug.utils import secure_filename

from ..db import get_db
from ..repositories.audit import add_audit_event
from ..repositories import documents as document_repository
from ..security.document_validation import InvalidDocumentContent, validate_document_content

MAX_DOCUMENT_BYTES = 7_000_000
ALLOWED_TYPES = {"pdf", "docx", "pptx"}
STORAGE_NAME_PATTERN = re.compile(r"^[a-f0-9]{32}\.(pdf|docx|pptx)$")
PUBLIC_FIELDS = (
    "document_id", "title", "author", "description", "keywords", "category_id",
    "category_name", "owner_name", "file_size", "file_type",
    "original_filename", "uploaded_at", "updated_at",
)


class DocumentError(Exception):
    """Base class for expected document-operation failures."""


class DocumentValidationError(DocumentError):
    pass


class DocumentNotFoundError(DocumentError):
    pass


class DocumentStorageError(DocumentError):
    pass


def public_document(row) -> dict:
    """Return public metadata only; never include the private storage name."""
    return {key: row[key] for key in PUBLIC_FIELDS if key in row.keys()}


def list_categories() -> list[dict]:
    return [dict(row) for row in document_repository.list_categories(get_db())]


def list_documents(*, user: dict, search: str = "", category_id: int | None = None,
                   date_from: str | None = None, date_to_exclusive: str | None = None,
                   sort: str = "newest", page: int = 1, page_size: int = 20):
    connection = get_db()
    rows, total = document_repository.list_documents(
        connection, role=user["role"], owner_id=user["user_id"], search=search,
        category_id=category_id, date_from=date_from,
        date_to_exclusive=date_to_exclusive, sort=sort, page=page, page_size=page_size,
    )
    return [public_document(row) for row in rows], total


def _audit(connection, user: dict, *, action: str, status: str, target: str | None) -> None:
    resolver = current_app.extensions.get("sedms_get_client_ip")
    ip_address = resolver() if resolver else None
    add_audit_event(
        connection, action=action, status=status, ip_address=ip_address,
        user_id=user["user_id"], user_identifier=user.get("email"), target=target,
    )


def _record_rejected_upload(user: dict, *, action: str, target: str = "upload") -> None:
    connection = get_db()
    try:
        connection.execute("BEGIN IMMEDIATE")
        _audit(connection, user, action=action, status="FAILED", target=target)
        connection.commit()
    except sqlite3.Error:
        connection.rollback()
        current_app.logger.exception("Could not record a rejected document upload")


def record_rejected_upload(user: dict, *, action: str, target: str = "upload") -> None:
    """Record rejected uploads including requests stopped by Flask's body limit."""
    _record_rejected_upload(user, action=action, target=target)


def _record_failed_operation(user: dict, action: str, target: str) -> None:
    _record_rejected_upload(user, action=action, target=target)


def _validate_metadata(data: dict) -> dict:
    if not isinstance(data, dict):
        raise DocumentValidationError("Provide document metadata.")
    title = data.get("title")
    author = data.get("author")
    if not isinstance(title, str) or not title.strip() or len(title.strip()) > 200 or "\x00" in title:
        raise DocumentValidationError("Document title is required and must be no more than 200 characters.")
    if not isinstance(author, str) or not author.strip() or len(author.strip()) > 160 or "\x00" in author:
        raise DocumentValidationError("Author is required and must be no more than 160 characters.")
    description = data.get("description", "")
    keywords = data.get("keywords", "")
    if description is None:
        description = ""
    if keywords is None:
        keywords = ""
    if not isinstance(description, str) or len(description) > 5000 or "\x00" in description:
        raise DocumentValidationError("Description must be text up to 5,000 characters.")
    if not isinstance(keywords, str) or len(keywords) > 1000 or "\x00" in keywords:
        raise DocumentValidationError("Keywords must be text up to 1,000 characters.")
    raw_category = data.get("category_id")
    if isinstance(raw_category, bool) or not isinstance(raw_category, (int, str)):
        raise DocumentValidationError("Select a valid category.") from None
    if isinstance(raw_category, str) and not raw_category.strip().isdigit():
        raise DocumentValidationError("Select a valid category.")
    category_id = int(raw_category)
    if category_id <= 0:
        raise DocumentValidationError("Select a valid category.")
    if not get_db().execute("SELECT 1 FROM categories WHERE category_id = ?", (category_id,)).fetchone():
        raise DocumentValidationError("Select a valid category.")
    return {
        "title": title.strip(), "author": author.strip(), "description": description.strip() or None,
        "keywords": keywords.strip() or None, "category_id": category_id,
    }


def _original_filename(filename: str, file_type: str) -> str:
    if not isinstance(filename, str):
        raise DocumentValidationError("Choose a document file.")
    leaf = filename.replace("\\", "/").rsplit("/", 1)[-1]
    safe_name = secure_filename(leaf)[:255]
    if not safe_name:
        safe_name = f"document.{file_type}"
    return safe_name


def _stage_upload(upload) -> tuple[Path, int, str, str]:
    if upload is None or not getattr(upload, "filename", ""):
        raise DocumentValidationError("Choose a PDF, DOCX, or PPTX file.")
    extension = Path(upload.filename.replace("\\", "/")).suffix.lower().lstrip(".")
    if extension not in ALLOWED_TYPES:
        raise DocumentValidationError("Only PDF, DOCX, and PPTX files are supported.")

    root = Path(current_app.config["PRIVATE_UPLOAD_PATH"]).resolve()
    staging_dir = root / ".staging"
    staging_dir.mkdir(parents=True, exist_ok=True)
    descriptor, staging_name = tempfile.mkstemp(prefix="sedms-", suffix=".part", dir=staging_dir)
    staging_path = Path(staging_name)
    size = 0
    try:
        with os.fdopen(descriptor, "wb") as destination:
            while True:
                chunk = upload.stream.read(64 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_DOCUMENT_BYTES:
                    raise DocumentValidationError("The maximum document size is exactly 7,000,000 bytes.")
                destination.write(chunk)
            destination.flush()
            os.fsync(destination.fileno())
        if size == 0:
            raise DocumentValidationError("Empty files cannot be uploaded.")
        try:
            validate_document_content(staging_path, extension)
        except InvalidDocumentContent as error:
            raise DocumentValidationError(str(error)) from error
        return staging_path, size, extension, _original_filename(upload.filename, extension)
    except Exception:
        staging_path.unlink(missing_ok=True)
        raise


def _new_storage_name(file_type: str) -> str:
    return f"{uuid4().hex}.{file_type}"


def publish_staged_file(staging_path: Path, storage_name: str) -> Path:
    """Publish without overwriting any existing storage name."""
    root = Path(current_app.config["PRIVATE_UPLOAD_PATH"]).resolve()
    if not STORAGE_NAME_PATTERN.fullmatch(storage_name):
        raise DocumentStorageError("A safe storage identifier could not be generated.")
    destination = root / storage_name
    try:
        with staging_path.open("rb") as source, destination.open("xb") as target:
            shutil.copyfileobj(source, target, length=64 * 1024)
            target.flush()
            os.fsync(target.fileno())
    except FileExistsError as error:
        raise DocumentStorageError("A storage-name collision occurred; retry the operation.") from error
    except OSError as error:
        destination.unlink(missing_ok=True)
        raise DocumentStorageError("The document could not be stored privately.") from error
    return destination


def _safe_private_path(storage_name: str, *, must_exist: bool = True) -> Path:
    if not isinstance(storage_name, str) or not STORAGE_NAME_PATTERN.fullmatch(storage_name):
        raise DocumentStorageError("The stored document identifier is invalid.")
    root = Path(current_app.config["PRIVATE_UPLOAD_PATH"]).resolve()
    path = root / storage_name
    if path.is_symlink():
        raise DocumentStorageError("The stored document path is invalid.")
    try:
        resolved = path.resolve(strict=must_exist)
        resolved.relative_to(root)
    except (OSError, ValueError) as error:
        raise DocumentNotFoundError("The document file is unavailable.") from error
    if resolved.parent != root or (must_exist and not resolved.is_file()):
        raise DocumentNotFoundError("The document file is unavailable.")
    return resolved


def _blocked_owner_access(connection, document_id: int, user: dict, action: str) -> None:
    _audit(
        connection, user, action="DOCUMENT_ACCESS_DENIED", status="BLOCKED",
        target=f"document:{document_id}:{action}",
    )


def get_document(document_id: int, user: dict):
    connection = get_db()
    row = document_repository.get_document(connection, document_id)
    if row is None:
        return None
    if user["role"] == "creator_admin" and row["owner_id"] != user["user_id"]:
        connection.execute("BEGIN IMMEDIATE")
        _blocked_owner_access(connection, document_id, user, "view")
        connection.commit()
        return None
    return row


def _positive_query_integer(value, label: str, *, maximum: int | None = None) -> int:
    if isinstance(value, bool):
        raise DocumentValidationError(f"{label} must be a positive whole number.")
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        raise DocumentValidationError(f"{label} must be a positive whole number.") from None
    if str(value).strip() != str(parsed) or parsed < 1 or (maximum is not None and parsed > maximum):
        suffix = f" (maximum {maximum})" if maximum is not None else ""
        raise DocumentValidationError(f"{label} must be a positive whole number{suffix}.")
    return parsed


def _validated_date(value, label: str) -> date | None:
    if value in (None, ""):
        return None
    try:
        parsed = date.fromisoformat(value)
    except (TypeError, ValueError):
        raise DocumentValidationError(f"{label} must be a valid date in YYYY-MM-DD format.") from None
    if parsed.isoformat() != value:
        raise DocumentValidationError(f"{label} must be a valid date in YYYY-MM-DD format.")
    return parsed


def categories_and_documents(*, user, search="", category_id=None, date_from=None,
                             date_to=None, sort="newest", page=1, page_size=20,
                             per_page=None):
    categories = list_categories()
    page = _positive_query_integer(page, "Page")
    if per_page is not None:
        page_size = per_page
    page_size = _positive_query_integer(page_size, "Per-page", maximum=100)
    if category_id is not None:
        category_id = _positive_query_integer(category_id, "Category")
        if not any(category["category_id"] == category_id for category in categories):
            raise DocumentValidationError("Select a valid category.")
    if not isinstance(search, str) or len(search) > 200 or "\x00" in search:
        raise DocumentValidationError("Search text must be no more than 200 characters.")
    if sort not in {"newest", "oldest"}:
        raise DocumentValidationError("Select a valid sort order.")
    start_date = _validated_date(date_from, "Start date")
    end_date = _validated_date(date_to, "End date")
    if start_date and end_date and start_date > end_date:
        raise DocumentValidationError("Start date must not be after end date.")
    end_exclusive = (end_date + timedelta(days=1)).isoformat() if end_date else None
    rows, total = list_documents(
        user=user, search=search, category_id=category_id,
        date_from=start_date.isoformat() if start_date else None,
        date_to_exclusive=end_exclusive, sort=sort, page=page, page_size=page_size,
    )
    pages = max(1, (total + page_size - 1) // page_size)
    if page > pages:
        page = pages
        rows, total = list_documents(
            user=user, search=search, category_id=category_id,
            date_from=start_date.isoformat() if start_date else None,
            date_to_exclusive=end_exclusive, sort=sort, page=page, page_size=page_size,
        )
    return categories, rows, total, page, pages


def upload_document(upload, data: dict, user: dict) -> dict:
    staging_path = None
    final_path = None
    try:
        metadata = _validate_metadata(data)
        staging_path, size, file_type, original_filename = _stage_upload(upload)
        storage_name = _new_storage_name(file_type)
        connection = get_db()
        try:
            connection.execute("BEGIN IMMEDIATE")
            document_id = document_repository.insert_document(
                connection, **metadata, owner_id=user["user_id"], file_size=size,
                file_type=file_type, original_filename=original_filename,
                storage_filename=storage_name,
            )
            final_path = publish_staged_file(staging_path, storage_name)
            _audit(connection, user, action="DOCUMENT_UPLOADED", status="SUCCESS", target=f"document:{document_id}")
            row = document_repository.get_document(connection, document_id)
            connection.commit()
            return row
        except Exception:
            connection.rollback()
            if final_path is not None:
                final_path.unlink(missing_ok=True)
            raise
    except DocumentValidationError:
        _record_rejected_upload(user, action="DOCUMENT_UPLOAD_REJECTED")
        raise
    except DocumentStorageError:
        _record_failed_operation(user, "DOCUMENT_UPLOAD_FAILED", "upload")
        raise
    except sqlite3.IntegrityError as error:
        _record_failed_operation(user, "DOCUMENT_UPLOAD_FAILED", "upload")
        raise DocumentValidationError("The document metadata references an invalid category or value.") from error
    except OSError as error:
        _record_failed_operation(user, "DOCUMENT_UPLOAD_FAILED", "upload")
        raise DocumentStorageError("The document could not be stored privately.") from error
    finally:
        if staging_path is not None:
            staging_path.unlink(missing_ok=True)


def update_document_metadata(document_id: int, data: dict, user: dict):
    allowed = {"title", "author", "description", "keywords", "category_id"}
    connection = get_db()
    try:
        connection.execute("BEGIN IMMEDIATE")
        existing = document_repository.get_document(connection, document_id)
        if existing is None:
            connection.commit()
            _record_failed_operation(user, "DOCUMENT_METADATA_UPDATE_REJECTED", f"document:{document_id}")
            return None
        if existing["owner_id"] != user["user_id"]:
            _blocked_owner_access(connection, document_id, user, "edit")
            connection.commit()
            return None
        if not isinstance(data, dict) or set(data) - allowed or not data:
            raise DocumentValidationError("Provide only valid document metadata fields.")
        merged = {
            "title": data.get("title", existing["title"]),
            "author": data.get("author", existing["author"]),
            "description": data.get("description", existing["description"]),
            "keywords": data.get("keywords", existing["keywords"]),
            "category_id": data.get("category_id", existing["category_id"]),
        }
        metadata = _validate_metadata(merged)
        changed = document_repository.update_metadata(
            connection, document_id, user["user_id"], **metadata,
        )
        if changed != 1:
            raise DocumentNotFoundError("Document not found.")
        _audit(connection, user, action="DOCUMENT_METADATA_UPDATED", status="SUCCESS", target=f"document:{document_id}")
        row = document_repository.get_document(connection, document_id)
        connection.commit()
        return row
    except DocumentValidationError:
        connection.rollback()
        _record_failed_operation(user, "DOCUMENT_METADATA_UPDATE_REJECTED", f"document:{document_id}")
        raise
    except Exception:
        connection.rollback()
        _record_failed_operation(user, "DOCUMENT_METADATA_UPDATE_FAILED", f"document:{document_id}")
        raise


def replace_document_file(document_id: int, upload, user: dict):
    connection = get_db()
    staging_path = None
    final_path = None
    try:
        # Reject missing and foreign-owned documents before reading or validating
        # any attacker-supplied replacement bytes.
        connection.execute("BEGIN IMMEDIATE")
        initial = document_repository.get_document(connection, document_id)
        if initial is None:
            connection.commit()
            _record_failed_operation(user, "DOCUMENT_REPLACEMENT_REJECTED", f"document:{document_id}")
            return None
        if initial["owner_id"] != user["user_id"]:
            _blocked_owner_access(connection, document_id, user, "replace")
            connection.commit()
            return None
        connection.commit()

        staging_path, size, file_type, original_filename = _stage_upload(upload)
        connection.execute("BEGIN IMMEDIATE")
        existing = document_repository.get_document(connection, document_id)
        if existing is None:
            connection.commit()
            _record_failed_operation(user, "DOCUMENT_REPLACEMENT_REJECTED", f"document:{document_id}")
            return None
        if existing["owner_id"] != user["user_id"]:
            _blocked_owner_access(connection, document_id, user, "replace")
            connection.commit()
            return None
        new_storage_name = _new_storage_name(file_type)
        final_path = publish_staged_file(staging_path, new_storage_name)
        # Re-read and enforce ownership in the write transaction immediately
        # before changing the document row.
        current = document_repository.get_document(connection, document_id)
        if current is None or current["owner_id"] != user["user_id"]:
            if current is not None:
                _blocked_owner_access(connection, document_id, user, "replace")
            connection.commit()
            final_path.unlink(missing_ok=True)
            final_path = None
            return None
        changed = document_repository.update_file(
            connection, document_id, user["user_id"], file_size=size, file_type=file_type,
            original_filename=original_filename, storage_filename=new_storage_name,
        )
        if changed != 1:
            raise DocumentNotFoundError("Document not found.")
        _audit(connection, user, action="DOCUMENT_REPLACED", status="SUCCESS", target=f"document:{document_id}")
        row = document_repository.get_document(connection, document_id)
        old_storage_name = existing["storage_filename"]
        connection.commit()
        try:
            _safe_private_path(old_storage_name).unlink(missing_ok=True)
        except (DocumentStorageError, DocumentNotFoundError, OSError):
            _record_failed_operation(user, "DOCUMENT_FILE_CLEANUP_FAILED", f"document:{document_id}")
            current_app.logger.exception("Replaced document left an unreferenced private file")
        return row
    except DocumentValidationError:
        connection.rollback()
        if staging_path is not None:
            staging_path.unlink(missing_ok=True)
        _record_rejected_upload(user, action="DOCUMENT_REPLACEMENT_REJECTED", target=f"document:{document_id}")
        raise
    except Exception as error:
        connection.rollback()
        if final_path is not None:
            final_path.unlink(missing_ok=True)
        if isinstance(error, DocumentError):
            _record_failed_operation(user, "DOCUMENT_REPLACEMENT_FAILED", f"document:{document_id}")
            raise
        if isinstance(error, OSError):
            _record_failed_operation(user, "DOCUMENT_REPLACEMENT_FAILED", f"document:{document_id}")
            raise DocumentStorageError("The replacement file could not be stored privately.") from error
        if isinstance(error, sqlite3.Error):
            _record_failed_operation(user, "DOCUMENT_REPLACEMENT_FAILED", f"document:{document_id}")
            raise DocumentStorageError("The replacement could not be committed; the previous document was retained.") from error
        raise
    finally:
        if staging_path is not None:
            staging_path.unlink(missing_ok=True)


def delete_document(document_id: int, user: dict) -> bool | None:
    connection = get_db()
    trash_path = None
    original_path = None
    try:
        connection.execute("BEGIN IMMEDIATE")
        existing = document_repository.get_document(connection, document_id)
        if existing is None:
            connection.commit()
            _record_failed_operation(user, "DOCUMENT_DELETE_FAILED", f"document:{document_id}")
            return None
        if existing["owner_id"] != user["user_id"]:
            _blocked_owner_access(connection, document_id, user, "delete")
            connection.commit()
            return None
        try:
            original_path = _safe_private_path(existing["storage_filename"])
        except DocumentNotFoundError:
            original_path = None
        if original_path is not None:
            trash_dir = Path(current_app.config["PRIVATE_UPLOAD_PATH"]).resolve() / ".trash"
            trash_dir.mkdir(parents=True, exist_ok=True)
            trash_path = trash_dir / f"{uuid4().hex}.deleted"
            os.replace(original_path, trash_path)
        deleted = document_repository.delete_document(connection, document_id, user["user_id"])
        if deleted != 1:
            raise DocumentNotFoundError("Document not found.")
        _audit(connection, user, action="DOCUMENT_DELETED", status="SUCCESS", target=f"document:{document_id}")
        connection.commit()
    except Exception as error:
        connection.rollback()
        if trash_path is not None and trash_path.exists() and original_path is not None:
            os.replace(trash_path, original_path)
        if isinstance(error, DocumentError):
            _record_failed_operation(user, "DOCUMENT_DELETE_FAILED", f"document:{document_id}")
            raise
        if isinstance(error, OSError):
            _record_failed_operation(user, "DOCUMENT_DELETE_FAILED", f"document:{document_id}")
            raise DocumentStorageError("The document file could not be safely removed.") from error
        if isinstance(error, sqlite3.Error):
            _record_failed_operation(user, "DOCUMENT_DELETE_FAILED", f"document:{document_id}")
            raise DocumentStorageError("The database could not complete document deletion.") from error
        raise
    if trash_path is not None:
        try:
            trash_path.unlink(missing_ok=True)
        except OSError:
            _record_failed_operation(user, "DOCUMENT_FILE_CLEANUP_FAILED", f"document:{document_id}")
            current_app.logger.exception("Document deleted from database but private trash cleanup failed")
    return True


def authorized_file(document_id: int, user: dict):
    row = get_document(document_id, user)
    if row is None:
        return None, None
    try:
        return row, _safe_private_path(row["storage_filename"])
    except DocumentNotFoundError:
        return row, None


def record_download_request(document_id: int, user: dict) -> None:
    """Record an authorized download response request, not client receipt/completion."""
    connection = get_db()
    try:
        connection.execute("BEGIN IMMEDIATE")
        row = document_repository.get_document(connection, document_id)
        if row is None or (user["role"] == "creator_admin" and row["owner_id"] != user["user_id"]):
            if row is not None:
                _blocked_owner_access(connection, document_id, user, "download")
            connection.commit()
            raise DocumentNotFoundError("Document not found.")
        _audit(connection, user, action="DOCUMENT_DOWNLOAD_REQUESTED", status="SUCCESS", target=f"document:{document_id}")
        connection.commit()
    except Exception:
        connection.rollback()
        raise
