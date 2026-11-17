"""JSON endpoints for protected document search and owner operations."""

from flask import Blueprint, g, jsonify, request

from ..documents import protected_document_file
from ..security.decorators import roles_required
from ..services import document_service
from ..services.document_service import DocumentError, DocumentValidationError

documents_api = Blueprint("documents_api", __name__)


def _document_error(error: DocumentError):
    status = 400 if isinstance(error, DocumentValidationError) else 500
    code = "invalid_document" if status == 400 else "document_operation_failed"
    return jsonify(error=code, message=str(error) if status == 400 else "The document operation could not be completed."), status


@documents_api.get("/api/documents")
@roles_required("creator_admin", "standard_user", denial_event="search")
def list_documents_api():
    search = request.args.get("q", "").strip()
    category_raw = request.args.get("category")
    try:
        categories, documents, total, page, pages = document_service.categories_and_documents(
            user=g.current_user, search=search, category_id=category_raw or None,
            date_from=request.args.get("date_from", ""),
            date_to=request.args.get("date_to", ""),
            sort=request.args.get("sort", "newest"),
            page=request.args.get("page", "1"),
            per_page=request.args.get("per_page", "20"),
        )
    except DocumentValidationError as error:
        return jsonify(error="invalid_search", message=str(error)), 400
    return jsonify(
        documents=documents,
        categories=categories,
        pagination={"page": page, "per_page": int(request.args.get("per_page", "20")),
                    "pages": pages, "total": total},
    )


@documents_api.get("/api/documents/<int:document_id>")
@roles_required("creator_admin", "standard_user", denial_event="view")
def get_document_api(document_id: int):
    row = document_service.get_document(document_id, g.current_user)
    if row is None:
        return jsonify(error="document_not_found"), 404
    return jsonify(document=document_service.public_document(row))


@documents_api.post("/api/documents")
@roles_required("creator_admin", denial_event="upload")
def upload_document_api():
    try:
        document = document_service.upload_document(
            request.files.get("file"), request.form.to_dict(), g.current_user,
        )
        return jsonify(document=document_service.public_document(document)), 201
    except DocumentError as error:
        return _document_error(error)


@documents_api.patch("/api/documents/<int:document_id>")
@roles_required("creator_admin", denial_event="edit")
def edit_document_api(document_id: int):
    try:
        row = document_service.update_document_metadata(
            document_id, request.get_json(silent=True), g.current_user,
        )
    except DocumentError as error:
        return _document_error(error)
    if row is None:
        return jsonify(error="document_not_found"), 404
    return jsonify(document=document_service.public_document(row))


@documents_api.put("/api/documents/<int:document_id>/file")
@roles_required("creator_admin", denial_event="replace")
def replace_document_api(document_id: int):
    try:
        row = document_service.replace_document_file(
            document_id, request.files.get("file"), g.current_user,
        )
    except DocumentError as error:
        return _document_error(error)
    if row is None:
        return jsonify(error="document_not_found"), 404
    return jsonify(document=document_service.public_document(row))


@documents_api.delete("/api/documents/<int:document_id>")
@roles_required("creator_admin", denial_event="delete")
def delete_document_api(document_id: int):
    try:
        deleted = document_service.delete_document(document_id, g.current_user)
    except DocumentError as error:
        return _document_error(error)
    if not deleted:
        return jsonify(error="document_not_found"), 404
    return jsonify(deleted=True)


@documents_api.get("/api/documents/<int:document_id>/download")
@roles_required("creator_admin", "standard_user", denial_event="download")
def download_document_api(document_id: int):
    return protected_document_file(document_id)


@documents_api.get("/api/documents/<int:document_id>/preview")
@roles_required("creator_admin", "standard_user", denial_event="preview")
def preview_document_api(document_id: int):
    row = document_service.get_document(document_id, g.current_user)
    if row is None or row["file_type"] != "pdf":
        return jsonify(error="document_not_found"), 404
    return protected_document_file(document_id, inline=True)
