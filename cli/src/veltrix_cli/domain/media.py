"""Media types of the files an analyst can add, read from their content (magic bytes), never their name."""

import zipfile
from io import BytesIO

OOXML = {
    "word/": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xl/": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "ppt/": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
}
IMAGE_TYPES = ("image/jpeg", "image/png", "image/tiff", "image/webp", "image/gif")
DOCUMENT_TYPES = ("application/pdf", *OOXML.values())
NAMES = {
    "image/jpeg": "JPEG",
    "image/png": "PNG",
    "image/tiff": "TIFF",
    "image/webp": "WebP",
    "image/gif": "GIF",
    "application/pdf": "PDF",
    OOXML["word/"]: "DOCX",
    OOXML["xl/"]: "XLSX",
    OOXML["ppt/"]: "PPTX",
}


def _ooxml(content: bytes) -> str | None:
    try:
        with zipfile.ZipFile(BytesIO(content)) as archive:
            names = archive.namelist()[:10_000]
    except (zipfile.BadZipFile, ValueError):
        return None
    if "[Content_Types].xml" not in names:
        return None
    for prefix, media_type in OOXML.items():
        if any(name.startswith(prefix) for name in names):
            return media_type
    return None


_SIGNATURES: tuple[tuple[tuple[bytes, ...], str], ...] = (
    ((b"\xff\xd8\xff",), "image/jpeg"),
    ((b"\x89PNG\r\n\x1a\n",), "image/png"),
    ((b"II*\x00", b"MM\x00*"), "image/tiff"),
    ((b"GIF87a", b"GIF89a"), "image/gif"),
)


def sniff(content: bytes) -> str | None:
    """The media type from the first bytes of the content; None when it is not supported."""
    found = next((media for prefixes, media in _SIGNATURES if content.startswith(prefixes)), None)
    if found is None and content.startswith(b"RIFF") and content[8:12] == b"WEBP":
        found = "image/webp"
    if found is None and b"%PDF-" in content[:1024]:
        found = "application/pdf"
    if found is None and content.startswith(b"PK\x03\x04"):
        found = _ooxml(content)
    return found
