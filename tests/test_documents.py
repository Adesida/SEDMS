"""Phase 2 document validation, authorization, storage, and retrieval tests."""

from io import BytesIO
import re
import sqlite3
from zipfile import ZIP_DEFLATED, ZipFile

import pytest
from pypdf import PdfWriter
from pypdf.generic import DecodedStreamObject, NameObject
from werkzeug.security import generate_password_hash

from app.db import get_db
from app.security.document_validation import InvalidDocumentContent, validate_document_content
from app.services import document_service

TEST_PASSWORD = "Test-Password-9!"


@pytest.fixture
def document_context(initialized_app):
    with initialized_app.app_context():
        connection = get_db()
        users = {}
        for role, email in (
            ("system_admin", "sysadmin@documents.test"),
            ("creator_admin", "creator-a@documents.test"),
            ("creator_admin", "creator-b@documents.test"),
            ("standard_user", "reader@documents.test"),
        ):
            cursor = connection.execute(
                "INSERT INTO users (full_name, email, password_hash, role, status, must_change_password) "
                "VALUES (?, ?, ?, ?, 'active', 0)",
                (role.replace("_", " ").title(), email,
                 generate_password_hash(TEST_PASSWORD, method="pbkdf2:sha256:1000"), role),
            )
            users[email] = cursor.lastrowid
        categories = [row[0] for row in connection.execute("SELECT category_id FROM categories ORDER BY category_id")]
        connection.commit()
    return initialized_app, users, categories


def csrf(client, path="/login"):
    response = client.get(path)
    assert response.status_code == 200, response.get_data(as_text=True)
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', response.get_data(as_text=True))
    assert match
    return match.group(1)


def login_as(app, email):
    client = app.test_client()
    token = csrf(client)
    response = client.post("/login", data={"csrf_token": token, "email": email, "password": TEST_PASSWORD})
    assert response.status_code == 302
    return client


def valid_pdf_bytes(*, padding_to=None, suspicious=False):
    writer = PdfWriter()
    writer.add_blank_page(width=72, height=72)
    if padding_to is not None:
        large_content = DecodedStreamObject()
        large_content.set_data(b"")
        writer.pages[0][NameObject("/Contents")] = writer._add_object(large_content)
    if suspicious:
        from pypdf.generic import DictionaryObject, TextStringObject
        action = DictionaryObject({
            NameObject("/S"): NameObject("/JavaScript"),
            NameObject("/JS"): TextStringObject("app.alert('not allowed')"),
        })
        writer._root_object[NameObject("/OpenAction")] = writer._add_object(action)
    output = BytesIO()
    writer.write(output)
    value = output.getvalue()
    if padding_to is not None:
        stream = writer.pages[0][NameObject("/Contents")].get_object()
        for _ in range(5):
            difference = padding_to - len(value)
            if difference == 0:
                break
            current = stream.get_data()
            stream.set_data(current + b" " * difference if difference > 0 else current[:difference])
            output = BytesIO()
            writer.write(output)
            value = output.getvalue()
    return value


def valid_ooxml_bytes(file_type: str, *, macro=False, unsafe_part=False, variant=None):
    if file_type == "docx":
        part = "word/document.xml"
        main_type = "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
        xml = b'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p/></w:body></w:document>'
        root_target = "word/document.xml"
    else:
        part = "ppt/presentation.xml"
        main_type = "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"
        xml = b'<p:presentation xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><p:sldMasterIdLst><p:sldMasterId id="2147483648" r:id="rIdMaster"/></p:sldMasterIdLst><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst><p:sldSz cx="9144000" cy="5143500" type="wide"/><p:notesSz cx="6858000" cy="9144000"/></p:presentation>'
        root_target = "ppt/presentation.xml"
    types = (
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        f'<Override PartName="/{part}" ContentType="{main_type}"/>'
        + ('<Override PartName="/ppt/slides/slide1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slide+xml"/><Override PartName="/ppt/slideMasters/slideMaster1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml"/><Override PartName="/ppt/slideLayouts/slideLayout1.xml" ContentType="application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml"/>' if file_type == 'pptx' else '')
        + ('<Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>' if macro else '')
        + '</Types>'
    ).encode()
    root_rels = (
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="{root_target}"/>'
        '</Relationships>'
    ).encode()
    contents = {"[Content_Types].xml": types, "_rels/.rels": root_rels, part: xml}
    if file_type == "pptx":
        contents["ppt/_rels/presentation.xml.rels"] = (
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide1.xml"/>'
            b'<Relationship Id="rIdMaster" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="slideMasters/slideMaster1.xml"/>'
            b'</Relationships>'
        )
        contents["ppt/slides/slide1.xml"] = (
            b'<p:sld xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
            b'<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr>'
            b'<p:grpSpPr/></p:spTree></p:cSld></p:sld>'
        )
        contents["ppt/slides/_rels/slide1.xml.rels"] = (
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>'
            b'</Relationships>'
        )
        contents["ppt/slideMasters/slideMaster1.xml"] = (
            b'<p:sldMaster xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main">'
            b'<p:cSld><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld>'
            b'<p:clrMap accent1="accent1" accent2="accent2" accent3="accent3" accent4="accent4" accent5="accent5" accent6="accent6" bg1="lt1" bg2="lt2" tx1="dk1" tx2="dk2" hlink="hlink" folHlink="folHlink"/>'
            b'</p:sldMaster>'
        )
        contents["ppt/slideMasters/_rels/slideMaster1.xml.rels"] = (
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideLayout" Target="../slideLayouts/slideLayout1.xml"/>'
            b'</Relationships>'
        )
        contents["ppt/slideLayouts/slideLayout1.xml"] = (
            b'<p:sldLayout xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main" type="blank" preserve="1">'
            b'<p:cSld name="Blank"><p:spTree><p:nvGrpSpPr><p:cNvPr id="1" name=""/><p:cNvGrpSpPr/><p:nvPr/></p:nvGrpSpPr><p:grpSpPr/></p:spTree></p:cSld>'
            b'<p:clrMapOvr><a:masterClrMapping xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main"/></p:clrMapOvr>'
            b'</p:sldLayout>'
        )
        contents["ppt/slideLayouts/_rels/slideLayout1.xml.rels"] = (
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slideMaster" Target="../slideMasters/slideMaster1.xml"/>'
            b'</Relationships>'
        )
    if variant == "missing-main-part":
        contents.pop(part)
    elif variant == "missing-root-relationship":
        contents.pop("_rels/.rels")
    elif variant == "malformed-relationship":
        contents["_rels/.rels"] = b"<Relationships><broken>"
    elif variant == "unsafe-relationship-target":
        contents["_rels/.rels"] = root_rels.replace(root_target.encode(), b"../../outside.xml")
    elif variant == "invalid-content-type":
        contents["[Content_Types].xml"] = types.replace(main_type.encode(), b"application/octet-stream")
    output = BytesIO()
    with ZipFile(output, "w", ZIP_DEFLATED) as archive:
        for name, data in contents.items():
            archive.writestr(name, data)
        if unsafe_part:
            archive.writestr("../outside.xml", b"unsafe")
    return output.getvalue()


def upload(client, *, content, filename="sample.pdf", token=None, fields=None, extra=None, api=True):
    body = {
        "title": "Research Circular",
        "author": "Dr. Ada Author",
        "category_id": "1",
        "description": "A protected university record",
        "keywords": "research circular",
    }
    body.update(fields or {})
    body.update(extra or {})
    body["file"] = (BytesIO(content), filename)
    endpoint = "/api/documents" if api else "/documents/upload"
    auth = token or csrf(client, "/documents" if api else "/documents/upload")
    if api:
        return client.post(endpoint, data=body, headers={"X-CSRFToken": auth}, content_type="multipart/form-data")
    body["csrf_token"] = auth
    return client.post(endpoint, data=body, content_type="multipart/form-data")


def create_doc(context, client, *, filename="sample.pdf", content=None, fields=None, extra=None):
    response = upload(client, content=content or valid_pdf_bytes(), filename=filename, fields=fields, extra=extra)
    assert response.status_code == 201, response.get_data(as_text=True)
    return response.get_json()["document"]


def test_creator_uploads_valid_pdf_and_owner_is_session_user(document_context):
    app, users, _ = document_context
    client = login_as(app, "creator-a@documents.test")
    result = upload(client, content=valid_pdf_bytes(), filename="../../class notes.pdf", extra={"owner_id": str(users["creator-b@documents.test"])})
    assert result.status_code == 201, result.get_data(as_text=True)
    document = result.get_json()["document"]
    assert document["owner_name"] == "Creator Admin"
    assert "storage_filename" not in document and "owner_id" not in document
    with app.app_context():
        row = get_db().execute("SELECT * FROM documents WHERE document_id=?", (document["document_id"],)).fetchone()
    assert row["owner_id"] == users["creator-a@documents.test"]
    assert row["original_filename"] == "class_notes.pdf"
    private = app.config["PRIVATE_UPLOAD_PATH"] / row["storage_filename"]
    assert private.is_file()
    assert private.resolve().is_relative_to(app.config["PRIVATE_UPLOAD_PATH"].resolve())
    assert not private.resolve().is_relative_to(app.static_folder)


@pytest.mark.parametrize("file_type", ["docx", "pptx"])
def test_creator_uploads_valid_ooxml_documents(document_context, file_type):
    app, _, _ = document_context
    client = login_as(app, "creator-a@documents.test")
    result = upload(client, content=valid_ooxml_bytes(file_type), filename=f"course.{file_type}")
    assert result.status_code == 201, result.get_data(as_text=True)
    assert result.get_json()["document"]["file_type"] == file_type


@pytest.mark.parametrize(
    ("file_type", "variant"),
    [
        ("docx", "missing-main-part"),
        ("docx", "missing-root-relationship"),
        ("pptx", "malformed-relationship"),
        ("pptx", "unsafe-relationship-target"),
        ("pptx", "invalid-content-type"),
    ],
)
def test_incomplete_ooxml_package_relationship_and_content_type_rejected(tmp_path, file_type, variant):
    path = tmp_path / f"invalid.{file_type}"
    path.write_bytes(valid_ooxml_bytes(file_type, variant=variant))
    with pytest.raises(InvalidDocumentContent):
        validate_document_content(path, file_type)


def test_exact_seven_million_bytes_is_accepted(document_context):
    app, _, _ = document_context
    client = login_as(app, "creator-a@documents.test")
    exact = valid_pdf_bytes(padding_to=7_000_000)
    assert len(exact) == 7_000_000
    response = upload(client, content=exact)
    assert response.status_code == 201, response.get_data(as_text=True)
    assert response.get_json()["document"]["file_size"] == 7_000_000


def test_file_over_exact_size_limit_is_rejected_and_audited(document_context):
    app, users, _ = document_context
    client = login_as(app, "creator-a@documents.test")
    too_large = valid_pdf_bytes(padding_to=7_000_001)
    assert len(too_large) == 7_000_001
    response = upload(client, content=too_large)
    assert response.status_code == 400
    with app.app_context():
        assert get_db().execute("SELECT count(*) FROM documents").fetchone()[0] == 0
        event = get_db().execute("SELECT user_id, action, status FROM audit_logs ORDER BY log_id DESC LIMIT 1").fetchone()
    assert tuple(event) == (users["creator-a@documents.test"], "DOCUMENT_UPLOAD_REJECTED", "FAILED")


@pytest.mark.parametrize(
    ("filename", "content"),
    [
        ("file.exe", b"MZ" + b"x" * 100),
        ("misleading.docx", b"%PDF-1.4\nnot a zip"),
        ("invalid.pdf", b"%PDF-1.4\nnot a valid PDF\n%%EOF"),
        ("bad.pptx", b"PK\x03\x04not a valid Office package"),
    ],
)
def test_unsupported_misleading_and_malformed_files_rejected(document_context, filename, content):
    app, _, _ = document_context
    client = login_as(app, "creator-a@documents.test")
    response = upload(client, content=content, filename=filename)
    assert response.status_code == 400
    with app.app_context():
        assert get_db().execute("SELECT count(*) FROM documents").fetchone()[0] == 0


def test_macro_enabled_or_traversal_ooxml_packages_are_rejected(document_context):
    app, _, _ = document_context
    client = login_as(app, "creator-a@documents.test")
    for content in (valid_ooxml_bytes("docx", macro=True), valid_ooxml_bytes("pptx", unsafe_part=True)):
        result = upload(client, content=content, filename="suspicious.docx" if b"word/" in content else "suspicious.pptx")
        assert result.status_code == 400


def test_pdf_with_active_javascript_is_rejected(document_context):
    app, _, _ = document_context
    client = login_as(app, "creator-a@documents.test")
    response = upload(client, content=valid_pdf_bytes(suspicious=True), filename="active.pdf")
    assert response.status_code == 400


@pytest.mark.parametrize("fields", [{"title": ""}, {"author": ""}, {"category_id": "9999"}])
def test_required_metadata_and_category_are_validated(document_context, fields):
    app, _, _ = document_context
    client = login_as(app, "creator-a@documents.test")
    response = upload(client, content=valid_pdf_bytes(), fields=fields)
    assert response.status_code == 400
    with app.app_context():
        assert get_db().execute("SELECT count(*) FROM documents").fetchone()[0] == 0


def test_empty_file_is_rejected(document_context):
    app, _, _ = document_context
    client = login_as(app, "creator-a@documents.test")
    response = upload(client, content=b"", filename="empty.pdf")
    assert response.status_code == 400


def test_upload_storage_and_database_failures_do_not_leave_orphan_files(document_context, monkeypatch):
    app, _, _ = document_context
    client = login_as(app, "creator-a@documents.test")
    monkeypatch.setattr(document_service.document_repository, "insert_document", lambda *args, **kwargs: (_ for _ in ()).throw(sqlite3.IntegrityError("forced failure")))
    response = upload(client, content=valid_pdf_bytes())
    assert response.status_code == 400
    storage = app.config["PRIVATE_UPLOAD_PATH"]
    with app.app_context():
        assert get_db().execute("SELECT count(*) FROM documents").fetchone()[0] == 0
    assert list(storage.glob("*.pdf")) == []
    assert list((storage / ".staging").glob("*")) == []


def test_upload_filesystem_failure_rolls_back_database_and_staging(document_context, monkeypatch):
    app, _, _ = document_context
    client = login_as(app, "creator-a@documents.test")
    def fail_publish(*args, **kwargs):
        raise OSError("simulated private-storage failure")
    monkeypatch.setattr(document_service, "publish_staged_file", fail_publish)
    response = upload(client, content=valid_pdf_bytes())
    assert response.status_code == 500
    with app.app_context():
        assert get_db().execute("SELECT count(*) FROM documents").fetchone()[0] == 0
    assert list((app.config["PRIVATE_UPLOAD_PATH"] / ".staging").glob("*")) == []


@pytest.mark.parametrize("email", ["sysadmin@documents.test", "reader@documents.test"])
def test_system_admin_and_standard_user_cannot_upload(document_context, email):
    app, _, _ = document_context
    client = login_as(app, email)
    response = upload(client, content=valid_pdf_bytes(), token=csrf(client, "/account/change-password"))
    assert response.status_code == 403


def test_unauthenticated_users_cannot_retrieve_documents(document_context):
    app, _, _ = document_context
    client = app.test_client()
    assert client.get("/api/documents").status_code == 401
    assert client.get("/api/documents/1/download").status_code == 401
    assert client.get("/api/documents/1/preview").status_code == 401


def test_creator_can_view_update_replace_and_delete_only_owned_documents(document_context):
    app, users, _ = document_context
    owner = login_as(app, "creator-a@documents.test")
    other = login_as(app, "creator-b@documents.test")
    document = create_doc(document_context, owner)
    document_id = document["document_id"]
    with app.app_context():
        original = get_db().execute(
            "SELECT storage_filename FROM documents WHERE document_id=?", (document_id,),
        ).fetchone()[0]
    original_path = app.config["PRIVATE_UPLOAD_PATH"] / original

    updated = owner.patch(
        f"/api/documents/{document_id}", json={"title": "Updated Research"},
        headers={"X-CSRFToken": csrf(owner, "/documents")},
    )
    assert updated.status_code == 200 and updated.get_json()["document"]["title"] == "Updated Research"

    forbidden_edit = other.patch(
        f"/api/documents/{document_id}", json={"title": "Stolen"},
        headers={"X-CSRFToken": csrf(other, "/documents")},
    )
    forbidden_delete = other.delete(
        f"/api/documents/{document_id}", headers={"X-CSRFToken": csrf(other, "/documents")},
    )
    assert forbidden_edit.status_code == forbidden_delete.status_code == 404
    assert original_path.is_file()
    with app.app_context():
        unchanged = get_db().execute(
            "SELECT owner_id, title, storage_filename FROM documents WHERE document_id=?", (document_id,),
        ).fetchone()
    assert unchanged["owner_id"] == users["creator-a@documents.test"]
    assert unchanged["title"] == "Updated Research" and unchanged["storage_filename"] == original

    replacement = owner.put(
        f"/api/documents/{document_id}/file",
        data={"file": (BytesIO(valid_pdf_bytes()), "replacement.pdf")},
        headers={"X-CSRFToken": csrf(owner, "/documents")},
        content_type="multipart/form-data",
    )
    assert replacement.status_code == 200
    with app.app_context():
        row = get_db().execute("SELECT owner_id, storage_filename FROM documents WHERE document_id=?", (document_id,)).fetchone()
        events = [r[0] for r in get_db().execute("SELECT action FROM audit_logs")]
    assert row["owner_id"] == users["creator-a@documents.test"]
    assert row["storage_filename"] != original
    assert not original_path.exists()
    assert "DOCUMENT_ACCESS_DENIED" in events and "DOCUMENT_REPLACED" in events


def test_foreign_creator_replacement_is_rejected_before_staging_or_validation(document_context, monkeypatch):
    app, users, _ = document_context
    owner = login_as(app, "creator-a@documents.test")
    attacker = login_as(app, "creator-b@documents.test")
    document = create_doc(document_context, owner)
    invoked = {"staging": False, "validation": False}

    def forbidden_stage(_upload):
        invoked["staging"] = True
        raise AssertionError("unauthorized replacement must not be staged")

    def forbidden_validation(*_args, **_kwargs):
        invoked["validation"] = True
        raise AssertionError("unauthorized replacement must not be validated")

    monkeypatch.setattr(document_service, "_stage_upload", forbidden_stage)
    monkeypatch.setattr(document_service, "validate_document_content", forbidden_validation)
    response = attacker.put(
        f"/api/documents/{document['document_id']}/file",
        data={"file": (BytesIO(b"not a document"), "attack.pdf")},
        headers={"X-CSRFToken": csrf(attacker, "/documents")},
        content_type="multipart/form-data",
    )
    assert response.status_code == 404
    assert invoked == {"staging": False, "validation": False}
    with app.app_context():
        row = get_db().execute(
            "SELECT owner_id FROM documents WHERE document_id=?", (document["document_id"],),
        ).fetchone()
        event = get_db().execute(
            "SELECT action, status, user_id FROM audit_logs ORDER BY log_id DESC LIMIT 1",
        ).fetchone()
    assert row["owner_id"] == users["creator-a@documents.test"]
    assert tuple(event) == ("DOCUMENT_ACCESS_DENIED", "BLOCKED", users["creator-b@documents.test"])


def test_creator_list_and_details_are_owner_scoped(document_context):
    app, _, _ = document_context
    owner = login_as(app, "creator-a@documents.test")
    other = login_as(app, "creator-b@documents.test")
    document = create_doc(document_context, owner)
    assert len(owner.get("/api/documents").get_json()["documents"]) == 1
    assert other.get("/api/documents").get_json()["documents"] == []
    assert other.get(f"/documents/{document['document_id']}").status_code == 404


def test_system_administrator_has_no_document_privileges(document_context):
    app, _, _ = document_context
    client = login_as(app, "sysadmin@documents.test")
    assert client.get("/documents").status_code == 403
    token = csrf(client, "/admin")
    headers = {"X-CSRFToken": token}
    assert client.post("/api/documents", data={}, headers=headers).status_code == 403
    assert client.patch("/api/documents/1", json={}, headers=headers).status_code == 403
    assert client.delete("/api/documents/1", headers=headers).status_code == 403


def test_standard_user_can_search_and_read_but_cannot_mutate(document_context):
    app, _, categories = document_context
    creator = login_as(app, "creator-a@documents.test")
    standard = login_as(app, "reader@documents.test")
    document = create_doc(document_context, creator, fields={
        "title": "Unique Title Needle", "author": "Distinct Author", "description": "rare description term", "keywords": "rare-keyword",
    })
    for field in ("Unique Title Needle", "Distinct Author", "rare description term", "rare-keyword"):
        result = standard.get("/api/documents", query_string={"q": field}).get_json()["documents"]
        assert [row["document_id"] for row in result] == [document["document_id"]]
    assert standard.get("/api/documents", query_string={"category": categories[1]}).get_json()["documents"] == []
    assert standard.get(f"/api/documents/{document['document_id']}").status_code == 200
    headers = {"X-CSRFToken": csrf(standard, "/documents")}
    assert standard.patch(f"/api/documents/{document['document_id']}", json={}, headers=headers).status_code == 403
    assert standard.put(f"/api/documents/{document['document_id']}/file", headers=headers).status_code == 403
    assert standard.delete(f"/api/documents/{document['document_id']}", headers=headers).status_code == 403


def test_category_filter_and_creator_metadata_edit(document_context):
    app, _, categories = document_context
    creator = login_as(app, "creator-a@documents.test")
    first = create_doc(document_context, creator, fields={"title": "Filter One", "category_id": categories[0]})
    create_doc(document_context, creator, fields={"title": "Filter Two", "category_id": categories[1]})
    result = creator.get("/api/documents", query_string={"category": categories[0]}).get_json()["documents"]
    assert [row["document_id"] for row in result] == [first["document_id"]]
    response = creator.patch(
        f"/api/documents/{first['document_id']}", json={"category_id": categories[1], "description": "updated"},
        headers={"X-CSRFToken": csrf(creator, "/documents")},
    )
    assert response.status_code == 200
    assert response.get_json()["document"]["category_id"] == categories[1]


def test_pdf_preview_is_inline_and_download_request_is_audited(document_context):
    app, users, _ = document_context
    creator = login_as(app, "creator-a@documents.test")
    standard = login_as(app, "reader@documents.test")
    document = create_doc(document_context, creator)
    preview = standard.get(f"/api/documents/{document['document_id']}/preview")
    assert preview.status_code == 200 and preview.mimetype == "application/pdf"
    assert preview.headers["Content-Disposition"].startswith("inline;")
    assert preview.headers["Cache-Control"] == "no-store, max-age=0"
    assert standard.get(f"/api/documents/{document['document_id']}/download").status_code == 200
    with app.app_context():
        event = get_db().execute("SELECT user_id, action, status, occurred_at, ip_address FROM audit_logs ORDER BY log_id DESC LIMIT 1").fetchone()
    assert event[0] == users["reader@documents.test"]
    assert tuple(event[1:3]) == ("DOCUMENT_DOWNLOAD_REQUESTED", "SUCCESS")
    assert event[3] and event[4]


@pytest.mark.parametrize("file_type", ["docx", "pptx"])
def test_ooxml_is_download_only(document_context, file_type):
    app, _, _ = document_context
    creator = login_as(app, "creator-a@documents.test")
    standard = login_as(app, "reader@documents.test")
    document = create_doc(document_context, creator, filename=f"course.{file_type}", content=valid_ooxml_bytes(file_type))
    assert standard.get(f"/api/documents/{document['document_id']}/preview").status_code == 404
    response = standard.get(f"/api/documents/{document['document_id']}/download")
    assert response.status_code == 200
    assert response.headers["Content-Disposition"].startswith("attachment;")


def test_creator_cannot_download_another_owners_document(document_context):
    app, _, _ = document_context
    owner = login_as(app, "creator-a@documents.test")
    other = login_as(app, "creator-b@documents.test")
    document = create_doc(document_context, owner)
    assert other.get(f"/api/documents/{document['document_id']}/download").status_code == 404
    with app.app_context():
        assert get_db().execute("SELECT action FROM audit_logs ORDER BY log_id DESC LIMIT 1").fetchone()[0] == "DOCUMENT_ACCESS_DENIED"


def test_download_filename_is_sanitized_and_private_path_is_not_exposed(document_context):
    app, _, _ = document_context
    creator = login_as(app, "creator-a@documents.test")
    document = create_doc(document_context, creator, filename="../../private report.pdf")
    response = creator.get(f"/api/documents/{document['document_id']}/download")
    assert response.status_code == 200
    assert "private_report.pdf" in response.headers["Content-Disposition"]
    assert str(app.config["PRIVATE_UPLOAD_PATH"]) not in response.headers["Content-Disposition"]
    assert b"storage_filename" not in response.get_data()


def test_delete_removes_database_record_and_private_file(document_context):
    app, users, _ = document_context
    creator = login_as(app, "creator-a@documents.test")
    document = create_doc(document_context, creator)
    with app.app_context():
        row = get_db().execute("SELECT storage_filename FROM documents WHERE document_id=?", (document["document_id"],)).fetchone()
    private_path = app.config["PRIVATE_UPLOAD_PATH"] / row[0]
    assert private_path.exists()
    deleted = creator.delete(
        f"/api/documents/{document['document_id']}", headers={"X-CSRFToken": csrf(creator, "/documents")}
    )
    assert deleted.status_code == 200 and not private_path.exists()
    with app.app_context():
        assert get_db().execute("SELECT count(*) FROM documents").fetchone()[0] == 0
        event = get_db().execute("SELECT user_id, action, status FROM audit_logs ORDER BY log_id DESC LIMIT 1").fetchone()
    assert tuple(event) == (users["creator-a@documents.test"], "DOCUMENT_DELETED", "SUCCESS")


def test_delete_database_failure_restores_private_file_and_record(document_context, monkeypatch):
    app, _, _ = document_context
    creator = login_as(app, "creator-a@documents.test")
    document = create_doc(document_context, creator)
    with app.app_context():
        row = get_db().execute("SELECT storage_filename FROM documents WHERE document_id=?", (document["document_id"],)).fetchone()
    private_path = app.config["PRIVATE_UPLOAD_PATH"] / row[0]
    monkeypatch.setattr(document_service.document_repository, "delete_document", lambda *args: (_ for _ in ()).throw(sqlite3.OperationalError("forced failure")))
    with app.app_context(), app.test_request_context("/api/documents/1"), pytest.raises(document_service.DocumentStorageError):
        document_service.delete_document(document["document_id"], {"user_id": 2, "email": "creator-a@documents.test"})
    assert private_path.is_file()
    with app.app_context():
        assert get_db().execute("SELECT count(*) FROM documents").fetchone()[0] == 1


def test_html_document_list_upload_details_and_delete_confirmation_render(document_context):
    app, _, _ = document_context
    creator = login_as(app, "creator-a@documents.test")
    document = create_doc(document_context, creator)
    listing = creator.get("/documents")
    detail = creator.get(f"/documents/{document['document_id']}")
    assert listing.status_code == 200 and b"Documents" in listing.data
    assert detail.status_code == 200 and b"PDF preview" in detail.data
    confirmation = creator.post(
        f"/documents/{document['document_id']}/delete/confirm",
        data={"csrf_token": csrf(creator, f"/documents/{document['document_id']}")},
    )
    assert confirmation.status_code == 200 and b"Delete this document?" in confirmation.data


def test_my_uploads_owner_action_links_and_html_delete_confirmation(document_context):
    app, users, _ = document_context
    creator = login_as(app, "creator-a@documents.test")
    document = create_doc(document_context, creator)
    listing = creator.get("/my-uploads")
    assert listing.status_code == 200
    assert b"Edit metadata" in listing.data and b"Replace file" in listing.data and b"Delete" in listing.data
    assert b"owner_operations.js" in listing.data
    token = csrf(creator, "/my-uploads")
    confirmation = creator.post(
        f"/documents/{document['document_id']}/delete/confirm", data={"csrf_token": token},
    )
    assert confirmation.status_code == 200
    deleted = creator.post(
        f"/documents/{document['document_id']}/delete", data={"csrf_token": token},
    )
    assert deleted.status_code == 302 and deleted.headers["Location"].endswith("/documents")
    with app.app_context():
        assert get_db().execute("SELECT count(*) FROM documents").fetchone()[0] == 0
        event = get_db().execute(
            "SELECT user_id, action, status, target FROM audit_logs ORDER BY log_id DESC LIMIT 1"
        ).fetchone()
    assert tuple(event) == (users["creator-a@documents.test"], "DOCUMENT_DELETED", "SUCCESS",
                            f"document:{document['document_id']}")


def test_html_upload_validates_and_persists_document(document_context):
    app, users, _ = document_context
    creator = login_as(app, "creator-a@documents.test")
    with app.app_context():
        category_id = get_db().execute("SELECT category_id FROM categories ORDER BY category_id LIMIT 1").fetchone()[0]
    response = creator.post(
        "/documents/upload",
        data={
            "csrf_token": csrf(creator, "/documents/upload"),
            "title": "Academic Archive",
            "author": "A. Researcher",
            "category_id": str(category_id),
            "file": (BytesIO(valid_pdf_bytes()), "archive.pdf"),
        },
        content_type="multipart/form-data",
    )
    assert response.status_code == 302 and "/documents/" in response.headers["Location"]
    with app.app_context():
        row = get_db().execute(
            "SELECT owner_id, file_size, file_type, storage_filename FROM documents WHERE title=?",
            ("Academic Archive",),
        ).fetchone()
        assert row["owner_id"] == users["creator-a@documents.test"]
        assert row["file_size"] > 0 and row["file_type"] == "pdf"
        private_file = app.config["PRIVATE_UPLOAD_PATH"] / row["storage_filename"]
        assert private_file.is_file()


def test_csrf_required_for_document_mutations(document_context):
    app, _, _ = document_context
    creator = login_as(app, "creator-a@documents.test")
    response = creator.post("/api/documents", data={})
    assert response.status_code == 400


def test_search_matches_title_author_keywords_and_description(document_context):
    app, _, _ = document_context
    creator = login_as(app, "creator-a@documents.test")
    item = create_doc(
        document_context, creator,
        fields={"title": "Quarterly archive", "author": "Unique Author",
                "keywords": "needlekeyword", "description": "needledescription"},
    )
    for term in ("Quarterly archive", "Unique Author", "needlekeyword", "needledescription"):
        response = creator.get("/api/documents", query_string={"q": term})
        assert response.status_code == 200
        assert [row["document_id"] for row in response.get_json()["documents"]] == [item["document_id"]]


def test_search_category_date_boundaries_and_combined_filters(document_context):
    app, _, categories = document_context
    creator = login_as(app, "creator-a@documents.test")
    left = create_doc(document_context, creator, fields={"title": "Boundary target", "category_id": str(categories[0])})
    middle = create_doc(document_context, creator, fields={"title": "Boundary target", "category_id": str(categories[1])})
    right = create_doc(document_context, creator, fields={"title": "Boundary target", "category_id": str(categories[0])})
    with app.app_context():
        db = get_db()
        for document, timestamp in ((left, "2026-05-31 23:59:59"),
                                    (middle, "2026-06-01 12:00:00"),
                                    (right, "2026-06-02 00:00:00")):
            db.execute("UPDATE documents SET uploaded_at=? WHERE document_id=?", (timestamp, document["document_id"]))
        db.commit()
    response = creator.get("/api/documents", query_string={
        "q": "Boundary target", "category": categories[0],
        "date_from": "2026-05-31", "date_to": "2026-06-01",
    })
    assert response.status_code == 200
    assert {row["document_id"] for row in response.get_json()["documents"]} == {left["document_id"]}
    exact_day = creator.get("/api/documents", query_string={"date_from": "2026-06-01", "date_to": "2026-06-01"})
    assert {row["document_id"] for row in exact_day.get_json()["documents"]} == {middle["document_id"]}


def test_sort_pagination_and_filter_criteria_are_preserved(document_context):
    app, _, _ = document_context
    creator = login_as(app, "creator-a@documents.test")
    documents = [create_doc(document_context, creator, fields={"title": f"Page result {index}"}) for index in range(3)]
    with app.app_context():
        db = get_db()
        for index, document in enumerate(documents):
            db.execute("UPDATE documents SET uploaded_at=? WHERE document_id=?",
                       (f"2026-06-0{index + 1} 10:00:00", document["document_id"]))
        db.commit()
    first = creator.get("/api/documents", query_string={"q": "Page result", "per_page": 1, "sort": "oldest"})
    assert first.status_code == 200
    assert first.get_json()["documents"][0]["document_id"] == documents[0]["document_id"]
    second = creator.get("/api/documents", query_string={"q": "Page result", "per_page": 1, "sort": "oldest", "page": 2})
    assert second.get_json()["documents"][0]["document_id"] == documents[1]["document_id"]
    listing = creator.get("/documents", query_string={
        "q": "Page result", "per_page": 1, "sort": "oldest", "category": "1",
        "date_from": "2026-06-01", "date_to": "2026-06-03",
    })
    html = listing.get_data(as_text=True)
    assert "date_from=2026-06-01" in html and "date_to=2026-06-03" in html
    assert "per_page=1" in html and "sort=oldest" in html and "category=1" in html


@pytest.mark.parametrize("query", [
    {"page": "0"}, {"page": "nope"}, {"per_page": "101"}, {"per_page": "0"},
    {"sort": "uploaded_at DESC; DROP TABLE documents"}, {"date_from": "2026-02-30"},
    {"date_to": "not-a-date"}, {"date_from": "2026-06-02", "date_to": "2026-06-01"},
    {"category": "1 OR 1=1"}, {"q": "x" * 201},
])
def test_invalid_search_parameters_are_rejected(document_context, query):
    app, _, _ = document_context
    reader = login_as(app, "reader@documents.test")
    api_response = reader.get("/api/documents", query_string=query)
    html_response = reader.get("/documents", query_string=query)
    assert api_response.status_code == 400
    assert html_response.status_code == 400


def test_literal_like_wildcard_and_empty_search_state(document_context):
    app, _, _ = document_context
    creator = login_as(app, "creator-a@documents.test")
    literal = create_doc(document_context, creator, fields={"title": "100% results"})
    create_doc(document_context, creator, fields={"title": "ordinary results"})
    response = creator.get("/api/documents", query_string={"q": "%"})
    assert [row["document_id"] for row in response.get_json()["documents"]] == [literal["document_id"]]
    empty = creator.get("/documents", query_string={"q": "no such document"})
    assert empty.status_code == 200
    assert b"No documents match your search" in empty.data


def test_sql_injection_search_is_treated_as_literal_text(document_context):
    app, _, _ = document_context
    creator = login_as(app, "creator-a@documents.test")
    create_doc(document_context, creator, fields={"title": "Protected result"})
    response = creator.get("/api/documents", query_string={"q": "' OR 1=1 --"})
    assert response.status_code == 200
    assert response.get_json()["documents"] == []
    with app.app_context():
        assert get_db().execute("SELECT count(*) FROM documents").fetchone()[0] == 1


def test_details_escape_untrusted_metadata_and_do_not_expose_storage_identifier(document_context):
    app, _, _ = document_context
    creator = login_as(app, "creator-a@documents.test")
    document = create_doc(document_context, creator, fields={"title": "<script>alert(1)</script>"})
    response = creator.get(f"/documents/{document['document_id']}")
    assert response.status_code == 200
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in response.data
    assert b"storage_filename" not in response.data
    assert str(app.config["PRIVATE_UPLOAD_PATH"]).encode() not in response.data


def test_direct_private_storage_url_is_not_served(document_context):
    app, _, _ = document_context
    creator = login_as(app, "creator-a@documents.test")
    document = create_doc(document_context, creator)
    with app.app_context():
        row = get_db().execute("SELECT storage_filename FROM documents WHERE document_id=?",
                               (document["document_id"],)).fetchone()
    assert creator.get("/static/" + row["storage_filename"]).status_code == 404


def test_my_uploads_page_is_creator_only_and_scoped_to_current_owner(document_context):
    app, _, _ = document_context
    owner = login_as(app, "creator-a@documents.test")
    other_owner = login_as(app, "creator-b@documents.test")
    standard = login_as(app, "reader@documents.test")
    system_admin = login_as(app, "sysadmin@documents.test")
    mine = create_doc(document_context, owner, fields={"title": "Owner A document", "author": "Owner A author"})
    theirs = create_doc(document_context, other_owner, fields={"title": "Owner B document"})

    response = owner.get("/my-uploads")
    assert response.status_code == 200
    assert b"Owner A document" in response.data
    assert b"Owner A author" in response.data
    assert b"My Uploads" in response.data and b"Replace file" in response.data
    assert b"Owner B document" not in response.data
    other_listing = other_owner.get("/my-uploads")
    assert b"Owner B document" in other_listing.data and b"Owner A document" not in other_listing.data
    assert standard.get("/my-uploads").status_code == 403
    assert system_admin.get("/my-uploads").status_code == 403
    assert app.test_client().get("/my-uploads").status_code == 302


def test_my_uploads_has_useful_empty_state(document_context):
    app, _, _ = document_context
    owner = login_as(app, "creator-a@documents.test")
    response = owner.get("/my-uploads")
    assert response.status_code == 200
    assert b"You have not uploaded any documents yet" in response.data
    assert b"Upload document" in response.data


def test_invalid_and_oversized_replacements_preserve_original_file_and_record(document_context):
    app, users, _ = document_context
    owner = login_as(app, "creator-a@documents.test")
    document = create_doc(document_context, owner, fields={"title": "Stable original"})
    with app.app_context():
        before = dict(get_db().execute(
            "SELECT owner_id, title, file_size, file_type, original_filename, storage_filename "
            "FROM documents WHERE document_id=?", (document["document_id"],),
        ).fetchone())
    original_path = app.config["PRIVATE_UPLOAD_PATH"] / before["storage_filename"]
    original_bytes = original_path.read_bytes()

    invalid = owner.put(
        f"/api/documents/{document['document_id']}/file",
        data={"file": (BytesIO(b"not a PDF"), "bad.pdf")},
        headers={"X-CSRFToken": csrf(owner, "/documents")}, content_type="multipart/form-data",
    )
    oversized = owner.put(
        f"/api/documents/{document['document_id']}/file",
        data={"file": (BytesIO(b"x" * 7_000_001), "large.pdf")},
        headers={"X-CSRFToken": csrf(owner, "/documents")}, content_type="multipart/form-data",
    )
    assert invalid.status_code == oversized.status_code == 400
    assert original_path.is_file() and original_path.read_bytes() == original_bytes
    with app.app_context():
        after = dict(get_db().execute(
            "SELECT owner_id, title, file_size, file_type, original_filename, storage_filename "
            "FROM documents WHERE document_id=?", (document["document_id"],),
        ).fetchone())
        events = [tuple(row) for row in get_db().execute(
            "SELECT action, status, user_id, target FROM audit_logs "
            "WHERE action='DOCUMENT_REPLACEMENT_REJECTED' ORDER BY log_id"
        )]
    assert after == before
    assert events == [
        ("DOCUMENT_REPLACEMENT_REJECTED", "FAILED", users["creator-a@documents.test"],
         f"document:{document['document_id']}"),
        ("DOCUMENT_REPLACEMENT_REJECTED", "FAILED", users["creator-a@documents.test"],
         f"document:{document['document_id']}"),
    ]
    assert list(app.config["PRIVATE_UPLOAD_PATH"].glob("*.pdf")) == [original_path]


def test_role_denials_for_owner_operations_are_audited_and_non_mutating(document_context):
    app, users, _ = document_context
    owner = login_as(app, "creator-a@documents.test")
    standard = login_as(app, "reader@documents.test")
    system_admin = login_as(app, "sysadmin@documents.test")
    document = create_doc(document_context, owner)
    document_id = document["document_id"]
    headers_standard = {"X-CSRFToken": csrf(standard, "/documents")}
    headers_admin = {"X-CSRFToken": csrf(system_admin, "/admin")}
    assert standard.patch(
        f"/api/documents/{document_id}", json={"title": "forbidden"}, headers=headers_standard,
    ).status_code == 403
    assert system_admin.delete(
        f"/api/documents/{document_id}", headers=headers_admin,
    ).status_code == 403
    with app.app_context():
        record = get_db().execute(
            "SELECT owner_id, title, storage_filename FROM documents WHERE document_id=?", (document_id,),
        ).fetchone()
        events = [tuple(row) for row in get_db().execute(
            "SELECT action, status, user_id, target FROM audit_logs "
            "WHERE action='DOCUMENT_ACCESS_DENIED' ORDER BY log_id"
        )]
        assert record["owner_id"] == users["creator-a@documents.test"]
    assert [event[:3] for event in events] == [
        ("DOCUMENT_ACCESS_DENIED", "BLOCKED", users["reader@documents.test"]),
        ("DOCUMENT_ACCESS_DENIED", "BLOCKED", users["sysadmin@documents.test"]),
    ]
    assert events[0][3] == f"document:{document_id}:edit"
    assert events[1][3] == f"document:{document_id}:delete"
    assert (app.config["PRIVATE_UPLOAD_PATH"] / record["storage_filename"]).is_file()


def test_invalid_owner_metadata_update_is_audited_without_changes(document_context):
    app, users, _ = document_context
    owner = login_as(app, "creator-a@documents.test")
    document = create_doc(document_context, owner)
    before = document["title"]
    response = owner.patch(
        f"/api/documents/{document['document_id']}", json={"title": ""},
        headers={"X-CSRFToken": csrf(owner, "/documents")},
    )
    assert response.status_code == 400
    with app.app_context():
        row = get_db().execute("SELECT title FROM documents WHERE document_id=?", (document["document_id"],)).fetchone()
        event = get_db().execute(
            "SELECT action, status, user_id, target FROM audit_logs ORDER BY log_id DESC LIMIT 1"
        ).fetchone()
    assert row["title"] == before
    assert tuple(event) == (
        "DOCUMENT_METADATA_UPDATE_REJECTED", "FAILED", users["creator-a@documents.test"],
        f"document:{document['document_id']}",
    )

