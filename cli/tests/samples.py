"""Synthetic images and documents for the file tests. Names, places and software are made up."""

import zipfile
from io import BytesIO

from PIL import Image
from PIL.TiffImagePlugin import IFDRational
from pypdf import PdfWriter

AUTHOR = "Alice Example"
CORE_NS = (
    'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
    'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/"'
)


def _dms(value: float) -> tuple[IFDRational, IFDRational, IFDRational]:
    degrees = int(value)
    minutes = int((value - degrees) * 60)
    seconds = round(((value - degrees) * 60 - minutes) * 60, 2)
    return IFDRational(degrees), IFDRational(minutes), IFDRational(int(seconds * 100), 100)


def jpeg(*, gps: tuple[float, float] | None = (48.858333, 2.294444), author: str = AUTHOR, color: int = 40) -> bytes:
    image = Image.new("RGB", (64, 48), (30, 120, 200))
    for x in range(32):
        for y in range(48):
            image.putpixel((x, y), (200, color, 40))
    exif = Image.Exif()
    exif[271], exif[272], exif[305], exif[315] = "ExampleCam", "ExampleCam X100", "Example Editor 2.1", author
    exif.get_ifd(0x8769)[36867] = "2024:05:17 14:03:22"
    if gps is not None:
        info = exif.get_ifd(0x8825)
        latitude, longitude = gps
        info[1], info[2] = ("N" if latitude >= 0 else "S"), _dms(abs(latitude))
        info[3], info[4] = ("E" if longitude >= 0 else "W"), _dms(abs(longitude))
        info[5], info[6] = b"\x00", IFDRational(35)
    out = BytesIO()
    image.save(out, "JPEG", exif=exif)
    return out.getvalue()


def png(width: int = 16, height: int = 16, mode: str = "RGB") -> bytes:
    out = BytesIO()
    Image.new(mode, (width, height)).save(out, "PNG")
    return out.getvalue()


def pdf(*, author: str = AUTHOR, password: str | None = None) -> bytes:
    writer = PdfWriter()
    writer.add_blank_page(200, 200)
    writer.add_blank_page(200, 200)
    writer.add_metadata(
        {
            "/Title": "Synthetic report",
            "/Author": author,
            "/Creator": "Example Writer",
            "/Producer": "Example PDF 1.0",
            "/CreationDate": "D:20240102030405+01'00'",
        }
    )
    if password:
        writer.encrypt(password)
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


def docx(
    *,
    author: str = AUTHOR,
    core: str | None = None,
    macros: bool = False,
    extra: dict[str, bytes] | None = None,
) -> bytes:
    core = core or (
        f'<?xml version="1.0"?><cp:coreProperties {CORE_NS}><dc:creator>{author}</dc:creator>'
        "<cp:lastModifiedBy>Bob Example</cp:lastModifiedBy><dcterms:created>2024-03-01T10:00:00Z</dcterms:created>"
        "<cp:revision>4</cp:revision></cp:coreProperties>"
    )
    app = (
        '<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/'
        'extended-properties"><Application>Example Office</Application><AppVersion>16.0</AppVersion>'
        "<Company>Example Corp</Company><Pages>3</Pages></Properties>"
    )
    out = BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", "<Types/>")
        archive.writestr("word/document.xml", "<w:document/>")
        archive.writestr("docProps/core.xml", core)
        archive.writestr("docProps/app.xml", app)
        if macros:
            archive.writestr("word/vbaProject.bin", b"\x00" * 16)
        for name, body in (extra or {}).items():
            archive.writestr(name, body)
    return out.getvalue()
