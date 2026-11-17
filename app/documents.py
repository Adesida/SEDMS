"""HTML document-management pages and protected file responses."""

from flask import Blueprint, abort, flash, g, redirect, render_template, request, send_file, url_for
from werkzeug.utils import secure_filename

from .security.decorators import roles_required
from .services import document_service
from .services.document_service import (
    DocumentError, DocumentNotFoundError, DocumentStorageError, DocumentValidationError,
)

documents_bp = Blueprint("documents", __name__)


def _safe_download_name(filename: str, file_type: str) -> str:
    candidate = secure_filename(filename or "")
    if not candidate:
        candidate = f"document.{file_type}"
    return candidate


def protected_document_file(document_id: int, *, inline: bool = False):
    user = g.current_user
    row, private_path = document_service.authorized_file(document_id, user)
    if row is None or private_path is None:
        abort(404)
    try:
        stream = private_path.open("rb")
    except OSError:
        abort(404)
    filename = _safe_download_name(row["original_filename"], row["file_type"])
    try:
        response = send_file(
            stream,
            mimetype={"pdf": "application/pdf", "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                      "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation"}[row["file_type"]],
            as_attachment=not inline,
            download_name=filename,
            conditional=False,
            max_age=0,
        )
        if not inline:
            # This confirms the authorized response was prepared. It deliberately
            # does not claim the client received the complete response body.
            document_service.record_download_request(document_id, user)
    except Exception:
        stream.close()
        raise
    response.headers["Cache-Control"] = "no-store, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.call_on_close(stream.close)
    return response


@documents_bp.get("/documents")
@roles_required("creator_admin", "standard_user", denial_event="search")
def list_page():
    search = request.args.get("q", "").strip()
    raw_category = request.args.get("category", "").strip()
    date_from = request.args.get("date_from", "").strip()
    date_to = request.args.get("date_to", "").strip()
    sort = request.args.get("sort", "newest")
    page = request.args.get("page", "1")
    per_page = request.args.get("per_page", "20")
    error = None
    try:
        categories, documents, total, page, pages = document_service.categories_and_documents(
            user=g.current_user, search=search, category_id=raw_category or None,
            date_from=date_from, date_to=date_to, sort=sort, page=page, per_page=per_page,
        )
    except DocumentValidationError as validation_error:
        categories = document_service.list_categories()
        documents, total, page, pages = [], 0, 1, 1
        error = str(validation_error)
    return render_template(
        "documents/list.html", documents=documents, categories=categories, total=total,
        page=page, pages=pages, search=search, selected_category=raw_category,
        date_from=date_from, date_to=date_to, sort=sort, per_page=per_page, error=error,
        search_state={key: value for key, value in request.args.items()
                      if key in {"q", "category", "date_from", "date_to", "sort", "per_page"}},
    ), 400 if error else 200


@documents_bp.get("/my-uploads")
@roles_required("creator_admin", denial_event="my_uploads")
def my_uploads_page():
    error = None
    per_page = request.args.get("per_page", "20")
    page = request.args.get("page", "1")
    try:
        _categories, documents, total, page, pages = document_service.categories_and_documents(
            user=g.current_user, page=page, per_page=per_page,
        )
    except DocumentValidationError as validation_error:
        documents, total, page, pages = [], 0, 1, 1
        error = str(validation_error)
    return render_template(
        "documents/my_uploads.html", documents=documents, total=total,
        page=page, pages=pages, per_page=per_page, error=error,
    ), 400 if error else 200


@documents_bp.route("/documents/upload", methods=["GET", "POST"])
@roles_required("creator_admin", denial_event="upload")
def upload_page():
    categories = document_service.list_categories()
    if request.method == "GET":
        return render_template("documents/upload.html", categories=categories, error=None)
    try:
        document = document_service.upload_document(
            request.files.get("file"), request.form.to_dict(), g.current_user,
        )
    except DocumentValidationError as error:
        return render_template("documents/upload.html", categories=categories, error=str(error)), 400
    except DocumentError:
        return render_template(
            "documents/upload.html", categories=categories,
            error="The upload could not be completed. Please retry or contact support.",
        ), 500
    flash("Document uploaded securely.", "success")
    return redirect(url_for("documents.detail_page", document_id=document["document_id"]))


@documents_bp.get("/documents/<int:document_id>")
@roles_required("creator_admin", "standard_user", denial_event="view")
def detail_page(document_id: int):
    row = document_service.get_document(document_id, g.current_user)
    if row is None:
        abort(404)
    is_owner = row["owner_id"] == g.current_user["user_id"]
    return render_template(
        "documents/detail.html", document=document_service.public_document(row),
        is_owner=is_owner, categories=document_service.list_categories(),
        search_state={key: value for key, value in request.args.items()
                      if key in {"q", "category", "date_from", "date_to", "sort", "per_page"}},
    )


@documents_bp.post("/documents/<int:document_id>/edit")
@roles_required("creator_admin", denial_event="edit")
def edit_page(document_id: int):
    try:
        row = document_service.update_document_metadata(
            document_id,
            {key: value for key, value in request.form.items() if key != "csrf_token"},
            g.current_user,
        )
    except DocumentValidationError as error:
        flash(str(error), "error")
        return redirect(url_for("documents.detail_page", document_id=document_id))
    if row is None:
        abort(404)
    flash("Document metadata updated.", "success")
    return redirect(url_for("documents.detail_page", document_id=document_id))


@documents_bp.post("/documents/<int:document_id>/replace")
@roles_required("creator_admin", denial_event="replace")
def replace_page(document_id: int):
    try:
        row = document_service.replace_document_file(
            document_id, request.files.get("file"), g.current_user,
        )
    except DocumentValidationError as error:
        flash(str(error), "error")
        return redirect(url_for("documents.detail_page", document_id=document_id))
    except DocumentError:
        flash("The replacement could not be completed. The existing document was retained.", "error")
        return redirect(url_for("documents.detail_page", document_id=document_id))
    if row is None:
        abort(404)
    flash("Document file replaced.", "success")
    return redirect(url_for("documents.detail_page", document_id=document_id))


@documents_bp.post("/documents/<int:document_id>/delete/confirm")
@roles_required("creator_admin", denial_event="delete")
def delete_confirmation(document_id: int):
    row = document_service.get_document(document_id, g.current_user)
    if row is None or row["owner_id"] != g.current_user["user_id"]:
        abort(404)
    return render_template("documents/delete_confirm.html", document=document_service.public_document(row))


@documents_bp.post("/documents/<int:document_id>/delete")
@roles_required("creator_admin", denial_event="delete")
def delete_page(document_id: int):
    deleted = document_service.delete_document(document_id, g.current_user)
    if not deleted:
        abort(404)
    flash("Document deleted.", "success")
    return redirect(url_for("documents.list_page"))


@documents_bp.get("/documents/<int:document_id>/download")
@roles_required("creator_admin", "standard_user", denial_event="download")
def download_page(document_id: int):
    return protected_document_file(document_id)


@documents_bp.get("/documents/<int:document_id>/preview")
@roles_required("creator_admin", "standard_user", denial_event="preview")
def preview_page(document_id: int):
    row = document_service.get_document(document_id, g.current_user)
    if row is None:
        abort(404)
    if row["file_type"] != "pdf":
        abort(404)
    return protected_document_file(document_id, inline=True)
