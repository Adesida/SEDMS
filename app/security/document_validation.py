"""Content validation for supported document formats."""

from pathlib import Path, PurePosixPath
import posixpath
import re
from urllib.parse import unquote, urlsplit
import zipfile
import xml.etree.ElementTree as ET

from pypdf import PdfReader


class InvalidDocumentContent(ValueError):
    """Raised when a file does not match a supported, safe document format."""


def validate_document_content(path: Path, file_type: str) -> None:
    if file_type == "pdf":
        _validate_pdf(path)
    elif file_type in {"docx", "pptx"}:
        _validate_ooxml(path, file_type)
    else:
        raise InvalidDocumentContent("Only PDF, DOCX, and PPTX files are supported.")


def _validate_pdf(path: Path) -> None:
    try:
        with path.open("rb") as source:
            header = source.read(8)
            source.seek(max(0, path.stat().st_size - 4096))
            trailer = source.read(4096)
        if not re.fullmatch(rb"%PDF-(?:1\.[0-7]|2\.0)", header) or b"%%EOF" not in trailer:
            raise InvalidDocumentContent("The file is not a complete PDF document.")

        with path.open("rb") as source:
            reader = PdfReader(source, strict=True)
            if reader.is_encrypted:
                raise InvalidDocumentContent("Encrypted PDF files are not accepted.")
            if not reader.pages:
                raise InvalidDocumentContent("The PDF must contain at least one page.")
            if len(reader.pages) > 20_000:
                raise InvalidDocumentContent("The PDF contains too many pages to process safely.")
            root = reader.trailer.get("/Root")
            if root is None or root.get("/Type") != "/Catalog":
                raise InvalidDocumentContent("The PDF catalog is missing or invalid.")
            if root.get("/OpenAction") is not None or root.get("/AA") is not None:
                raise InvalidDocumentContent("PDFs with automatic actions are not accepted.")
            names = root.get("/Names")
            if names is not None:
                names = names.get_object()
                if names.get("/JavaScript") is not None or names.get("/EmbeddedFiles") is not None:
                    raise InvalidDocumentContent("PDF scripts and embedded files are not accepted.")
            for page in reader.pages:
                if page.get("/AA") is not None:
                    raise InvalidDocumentContent("PDF pages with automatic actions are not accepted.")
                for annotation_ref in page.get("/Annots", []):
                    annotation = annotation_ref.get_object()
                    if annotation.get("/Subtype") == "/FileAttachment":
                        raise InvalidDocumentContent("PDF embedded attachments are not accepted.")
                    action_ref = annotation.get("/A")
                    if action_ref is not None:
                        action = action_ref.get_object()
                        if action.get("/S") in {"/JavaScript", "/Launch"}:
                            raise InvalidDocumentContent("PDFs with executable actions are not accepted.")
            reader.close()
    except InvalidDocumentContent:
        raise
    except Exception as error:
        raise InvalidDocumentContent("The PDF file is malformed or unsupported.") from error


def _validate_ooxml(path: Path, file_type: str) -> None:
    required_part = "word/document.xml" if file_type == "docx" else "ppt/presentation.xml"
    package_relationships = "_rels/.rels"
    main_content_type = (
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"
        if file_type == "docx"
        else "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml"
    )
    try:
        with zipfile.ZipFile(path, "r") as archive:
            entries = archive.infolist()
            if len(entries) > 4096:
                raise InvalidDocumentContent("The Office document contains too many parts.")
            names = set()
            total_uncompressed = 0
            for entry in entries:
                name = entry.filename
                part = PurePosixPath(name)
                mode = (entry.external_attr >> 16) & 0o170000
                if (not part.parts or "\\" in name or part.is_absolute() or ".." in part.parts or ":" in part.parts[0] or
                        mode == 0o120000 or entry.flag_bits & 0x1):
                    raise InvalidDocumentContent("The Office document contains unsafe archive entries.")
                if name in names:
                    raise InvalidDocumentContent("The Office document contains duplicate archive entries.")
                names.add(name)
                total_uncompressed += entry.file_size
                if total_uncompressed > 100_000_000:
                    raise InvalidDocumentContent("The Office document expands beyond the safe processing limit.")
                if entry.file_size and (not entry.compress_size or entry.file_size / entry.compress_size > 1000):
                    raise InvalidDocumentContent("The Office document has a suspicious compression ratio.")
                lowered = name.lower()
                if "vbaproject.bin" in lowered or lowered.startswith("word/embeddings/") or lowered.startswith("ppt/embeddings/"):
                    raise InvalidDocumentContent("Macros and embedded files are not accepted.")
            if "[Content_Types].xml" not in names or package_relationships not in names or required_part not in names:
                raise InvalidDocumentContent("The file is not a complete DOCX/PPTX package.")
            if archive.testzip() is not None:
                raise InvalidDocumentContent("The Office document has a corrupt archive part.")
            content_types_bytes = archive.read("[Content_Types].xml")
            main_part_bytes = archive.read(required_part)
            parts = {name: archive.read(name) for name in names if not name.endswith("/")}
        if b"macroenabled" in content_types_bytes.lower() or b"vbaproject" in content_types_bytes.lower():
            raise InvalidDocumentContent("Macro-enabled Office files are not accepted.")
        content_types = _parse_xml(content_types_bytes)
        content_type_map = _validate_content_types(content_types, parts)
        if content_type_map.get(required_part) != main_content_type:
            raise InvalidDocumentContent("The Office package content type does not match its extension.")
        root = _parse_xml(main_part_bytes)
        package_rels = _parse_relationships(parts[package_relationships], package_relationships, parts)
        office_relationship_type = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument"
        office_targets = [target for rel_type, target in package_rels.values() if rel_type == office_relationship_type]
        if office_targets != [required_part]:
            raise InvalidDocumentContent("The Office package root relationship is missing or inconsistent.")

        if file_type == "docx":
            _validate_docx_structure(root, parts, content_type_map)
        else:
            _validate_pptx_structure(root, parts, content_type_map)
    except InvalidDocumentContent:
        raise
    except Exception as error:
        raise InvalidDocumentContent("The Office document is malformed or unsupported.") from error


_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
_CT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
_WORD_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
_PRESENTATION_NS = "http://schemas.openxmlformats.org/presentationml/2006/main"
_OFFICE_REL_BASE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/"


def _validate_content_types(root, parts: dict[str, bytes]) -> dict[str, str]:
    if root.tag != f"{{{_CT_NS}}}Types":
        raise InvalidDocumentContent("The Office content-type declarations are invalid.")
    defaults = {}
    overrides = {}
    for node in root:
        if node.tag == f"{{{_CT_NS}}}Default":
            extension, content_type = node.attrib.get("Extension"), node.attrib.get("ContentType")
            key = extension.lower() if extension else ""
            if not key or not content_type or key in defaults or "/" in key or "\\" in key:
                raise InvalidDocumentContent("The Office package contains invalid default content types.")
            defaults[key] = content_type
        elif node.tag == f"{{{_CT_NS}}}Override":
            part_name, content_type = node.attrib.get("PartName"), node.attrib.get("ContentType")
            if not part_name or not content_type or not part_name.startswith("/"):
                raise InvalidDocumentContent("The Office package contains invalid content-type overrides.")
            part_name = unquote(part_name[1:])
            if part_name not in parts or part_name in overrides:
                raise InvalidDocumentContent("The Office package contains inconsistent content-type overrides.")
            overrides[part_name] = content_type
        else:
            raise InvalidDocumentContent("The Office package contains an unsupported content-type declaration.")

    declared = {}
    for part_name in parts:
        if part_name == "[Content_Types].xml":
            continue
        content_type = overrides.get(part_name)
        if content_type is None:
            extension = part_name.rsplit("/", 1)[-1].rsplit(".", 1)[-1].lower() if "." in part_name.rsplit("/", 1)[-1] else ""
            content_type = defaults.get(extension)
        if not content_type:
            raise InvalidDocumentContent("An Office package part has no declared content type.")
        declared[part_name] = content_type
    if defaults.get("rels") != "application/vnd.openxmlformats-package.relationships+xml":
        raise InvalidDocumentContent("The Office relationship content type is missing or invalid.")
    return declared


def _relationship_source(rels_part: str) -> str:
    if rels_part == "_rels/.rels":
        return ""
    parent = PurePosixPath(rels_part).parent
    if parent.name != "_rels" or not rels_part.endswith(".rels"):
        raise InvalidDocumentContent("An Office relationships part has an invalid location.")
    return str(parent.parent / PurePosixPath(rels_part).name[:-5])


def _parse_relationships(data: bytes, rels_part: str, parts: dict[str, bytes]):
    root = _parse_xml(data)
    if root.tag != f"{{{_REL_NS}}}Relationships":
        raise InvalidDocumentContent("An Office relationships part is malformed.")
    source = _relationship_source(rels_part)
    relationships = {}
    for node in root:
        if node.tag != f"{{{_REL_NS}}}Relationship":
            raise InvalidDocumentContent("An Office relationships part contains an invalid element.")
        rel_id = node.attrib.get("Id", "")
        rel_type = node.attrib.get("Type", "")
        target = node.attrib.get("Target", "")
        mode = node.attrib.get("TargetMode", "Internal")
        if not rel_id or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", rel_id) or rel_id in relationships or not rel_type or not target:
            raise InvalidDocumentContent("An Office relationship is incomplete or duplicated.")
        parsed = urlsplit(target)
        if mode == "External":
            if (not rel_type.endswith("/hyperlink") or parsed.scheme.lower() not in {"http", "https", "mailto"}
                    or parsed.username or parsed.password):
                raise InvalidDocumentContent("An Office external relationship is unsafe or unsupported.")
            resolved = None
        elif mode == "Internal":
            if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
                raise InvalidDocumentContent("An Office internal relationship has an invalid target URI.")
            decoded = unquote(parsed.path)
            if "\\" in decoded or "\x00" in decoded:
                raise InvalidDocumentContent("An Office relationship target is unsafe.")
            resolved = posixpath.normpath(decoded.lstrip("/") if decoded.startswith("/") else posixpath.join(posixpath.dirname(source), decoded))
            if resolved in {"", ".", ".."} or resolved.startswith("../") or resolved not in parts:
                raise InvalidDocumentContent("An Office relationship target is missing or escapes the package.")
        else:
            raise InvalidDocumentContent("An Office relationship has an invalid target mode.")
        relationships[rel_id] = (rel_type, resolved)
    return relationships


def _validate_docx_structure(root, parts: dict[str, bytes], content_types: dict[str, str]) -> None:
    if root.tag != f"{{{_WORD_NS}}}document":
        raise InvalidDocumentContent("The DOCX main document structure is invalid.")
    body = root.find(f"{{{_WORD_NS}}}body")
    if body is None or not list(body):
        raise InvalidDocumentContent("The DOCX document body is missing or empty.")
    for name in parts:
        if name.endswith(".rels"):
            _parse_relationships(parts[name], name, parts)
    # Wordprocessing documents may legitimately omit a document relationships
    # part when they contain no styles, images, headers, or other related parts.


def _validate_pptx_structure(root, parts: dict[str, bytes], content_types: dict[str, str]) -> None:
    if root.tag != f"{{{_PRESENTATION_NS}}}presentation":
        raise InvalidDocumentContent("The PPTX presentation structure is invalid.")
    slide_list = root.find(f"{{{_PRESENTATION_NS}}}sldIdLst")
    if slide_list is None or not list(slide_list):
        raise InvalidDocumentContent("The PPTX presentation must contain at least one slide.")
    master_list = root.find(f"{{{_PRESENTATION_NS}}}sldMasterIdLst")
    if master_list is None or not list(master_list):
        raise InvalidDocumentContent("The PPTX presentation must reference a slide master.")
    presentation_rels_part = "ppt/_rels/presentation.xml.rels"
    if presentation_rels_part not in parts:
        raise InvalidDocumentContent("The PPTX presentation relationships are missing.")
    relationships = _parse_relationships(parts[presentation_rels_part], presentation_rels_part, parts)
    layout_targets = set()
    for master_id in master_list:
        rel_id = master_id.attrib.get(f"{{{_OFFICE_REL_BASE.rstrip('/')}}}id")
        relationship = relationships.get(rel_id)
        if relationship is None or not relationship[0].endswith("/slideMaster") or relationship[1] is None:
            raise InvalidDocumentContent("A PPTX slide-master relationship is missing or inconsistent.")
        target = relationship[1]
        if content_types.get(target) != "application/vnd.openxmlformats-officedocument.presentationml.slideMaster+xml":
            raise InvalidDocumentContent("A PPTX slide master has an invalid content type.")
        master_root = _parse_xml(parts[target])
        if (master_root.tag != f"{{{_PRESENTATION_NS}}}sldMaster"
                or master_root.find(f"{{{_PRESENTATION_NS}}}cSld") is None
                or master_root.find(f".//{{{_PRESENTATION_NS}}}spTree") is None
                or master_root.find(f"{{{_PRESENTATION_NS}}}clrMap") is None):
            raise InvalidDocumentContent("A PPTX slide master has an invalid structure.")
        master_rels = _relationship_part_for(target)
        if master_rels not in parts:
            raise InvalidDocumentContent("A PPTX slide master has no layout relationships.")
        master_relationships = _parse_relationships(parts[master_rels], master_rels, parts)
        layouts = [value for value in master_relationships.values() if value[0].endswith("/slideLayout")]
        if not layouts:
            raise InvalidDocumentContent("A PPTX slide master has no slide layout.")
        for layout_type, layout_target in layouts:
            if layout_target is None or content_types.get(layout_target) != "application/vnd.openxmlformats-officedocument.presentationml.slideLayout+xml":
                raise InvalidDocumentContent("A PPTX slide layout has an invalid target or content type.")
            layout_root = _parse_xml(parts[layout_target])
            if (layout_root.tag != f"{{{_PRESENTATION_NS}}}sldLayout"
                    or layout_root.find(f"{{{_PRESENTATION_NS}}}cSld") is None
                    or layout_root.find(f".//{{{_PRESENTATION_NS}}}spTree") is None
                    or layout_root.find("{http://schemas.openxmlformats.org/presentationml/2006/main}clrMapOvr") is None):
                raise InvalidDocumentContent("A PPTX slide layout has an invalid structure.")
            layout_rels = _relationship_part_for(layout_target)
            if layout_rels not in parts:
                raise InvalidDocumentContent("A PPTX slide layout has no master relationship.")
            back_references = _parse_relationships(parts[layout_rels], layout_rels, parts)
            if not any(rel_type.endswith("/slideMaster") and target_part == target for rel_type, target_part in back_references.values()):
                raise InvalidDocumentContent("A PPTX slide layout references an inconsistent master.")
            layout_targets.add(layout_target)
    slide_ids = set()
    slide_targets = set()
    for slide_id in slide_list:
        rel_id = slide_id.attrib.get(f"{{{_OFFICE_REL_BASE.rstrip('/')}}}id")
        if not rel_id or rel_id in slide_ids:
            raise InvalidDocumentContent("The PPTX slide list contains a missing or duplicate relationship.")
        slide_ids.add(rel_id)
        relationship = relationships.get(rel_id)
        if relationship is None or not relationship[0].endswith("/slide") or relationship[1] is None:
            raise InvalidDocumentContent("A PPTX slide relationship is missing or inconsistent.")
        slide_target = relationship[1]
        if slide_target in slide_targets or content_types.get(slide_target) != "application/vnd.openxmlformats-officedocument.presentationml.slide+xml":
            raise InvalidDocumentContent("A PPTX slide has a duplicate target or invalid content type.")
        slide_targets.add(slide_target)
        slide_root = _parse_xml(parts[slide_target])
        if slide_root.tag != f"{{{_PRESENTATION_NS}}}sld" or slide_root.find(f"{{{_PRESENTATION_NS}}}cSld") is None or slide_root.find(f".//{{{_PRESENTATION_NS}}}spTree") is None:
            raise InvalidDocumentContent("A PPTX slide has an invalid structure.")
        slide_rels_part = _relationship_part_for(slide_target)
        if slide_rels_part not in parts:
            raise InvalidDocumentContent("A PPTX slide has no layout relationship.")
        slide_relationships = _parse_relationships(parts[slide_rels_part], slide_rels_part, parts)
        if not any(rel_type.endswith("/slideLayout") and target_part in layout_targets for rel_type, target_part in slide_relationships.values()):
            raise InvalidDocumentContent("A PPTX slide has no valid slide-layout relationship.")
    slide_relationships = [value for value in relationships.values() if value[0].endswith("/slide")]
    if len(slide_relationships) != len(slide_ids):
        raise InvalidDocumentContent("The PPTX slide relationships do not match the presentation slide list.")
    for name in parts:
        if name.endswith(".rels") and name != presentation_rels_part:
            _parse_relationships(parts[name], name, parts)


def _relationship_part_for(source_part: str) -> str:
    source = PurePosixPath(source_part)
    return str(source.parent / "_rels" / f"{source.name}.rels")


def _parse_xml(data: bytes):
    lowered = data.lower()
    if b"<!doctype" in lowered or b"<!entity" in lowered:
        raise InvalidDocumentContent("Office XML declarations and entities are not accepted.")
    return ET.fromstring(data)
