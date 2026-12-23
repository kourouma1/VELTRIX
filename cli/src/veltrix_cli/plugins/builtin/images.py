"""Image intelligence: metadata and GPS position of an image the analyst added.

The image is parsed by Pillow in an isolated process (see `_isolated`). Its pixels are decoded
only to compute a perceptual hash, after a size check. EXIF metadata is written by the device or
software, and anyone can edit or remove it: it is reported with a medium confidence at most.
"""

import warnings
from datetime import datetime
from io import BytesIO
from typing import Any, ClassVar

from veltrix_cli.domain.media import IMAGE_TYPES
from veltrix_cli.domain.targets import Target, TargetType
from veltrix_cli.errors import AnalysisError, ValidationError
from veltrix_cli.plugins.base import Health, HealthStatus, Observation, Plugin, PluginContext
from veltrix_cli.plugins.builtin._common import HIGH, MEDIUM, now
from veltrix_cli.plugins.builtin._isolated import run_isolated
from veltrix_cli.sanitize import clean_text

MAX_PIXELS = 60_000_000
CONTENT_REASON = "Computed from the file's content."
EXIF_REASON = "Read from the image's EXIF metadata, written by the device or software; anyone can edit or remove it."
GPS_REASON = (
    "GPS position written in the image's metadata by the device or software. It can be edited or wrong, "
    "and it is where the device was, not necessarily the subject."
)

# EXIF tag -> observation type. 0th IFD: 271 Make, 272 Model, 305 Software, 315 Artist, 33432 Copyright,
# 270 ImageDescription, 306 DateTime. Exif IFD: 36867 DateTimeOriginal, 42036 LensModel.
_IFD0 = {305: "image.software", 315: "image.author", 33432: "image.copyright", 270: "image.description"}
_EXIF = {36867: "image.taken_at", 42036: "image.lens"}
_EXIF_IFD, _GPS_IFD = 0x8769, 0x8825


def _open(content: bytes) -> Any:
    from PIL import Image  # noqa: PLC0415 - imported in the isolated process only

    Image.MAX_IMAGE_PIXELS = MAX_PIXELS
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            image = Image.open(BytesIO(content))
    except (Image.DecompressionBombWarning, Image.DecompressionBombError):
        raise AnalysisError("the image is too large to analyse") from None
    width, height = image.size
    if width * height > MAX_PIXELS:
        raise AnalysisError("the image is too large to analyse ({width}x{height})", width=width, height=height)
    return image


def _text(value: object) -> str | None:
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    text = clean_text(str(value).strip("\x00 "), limit=300) if value is not None else ""
    return text or None


def _exif_time(value: str) -> str:
    """EXIF dates are "YYYY:MM:DD HH:MM:SS" in the device's local time, without a time zone."""
    try:
        return datetime.strptime(value, "%Y:%m:%d %H:%M:%S").isoformat()
    except ValueError:
        return value


def _dhash(image: Any) -> str:
    """64-bit difference hash: close images give close hashes; it identifies nobody."""
    small = image.convert("L").resize((9, 8))
    pixels = small.tobytes()  # mode L: one byte per pixel
    bits = 0
    for row in range(8):
        for column in range(8):
            bits = (bits << 1) | (pixels[row * 9 + column] > pixels[row * 9 + column + 1])
    return f"{bits:016x}"


def analyse_image(content: bytes, collected_iso: str) -> list[Observation]:
    """Image facts. Runs in the isolated process: pure, no network, no file written."""
    collected = datetime.fromisoformat(collected_iso)
    image = _open(content)

    def fact(kind: str, value: str, reason: str, confidence: float, source: str, **extra: object) -> Observation:
        return Observation(kind, value, source, None, collected, "local", confidence, reason, None, dict(extra))

    width, height = image.size
    found = [
        fact("image.format", str(image.format), CONTENT_REASON, HIGH, "file"),
        fact("image.dimensions", f"{width}x{height}", CONTENT_REASON, HIGH, "file", width=width, height=height),
    ]
    exif = image.getexif()
    make, model = _text(exif.get(271)), _text(exif.get(272))
    if model:
        camera = model if make and model.lower().startswith(make.lower()) else " ".join(filter(None, (make, model)))
        found.append(fact("image.camera", camera, EXIF_REASON, MEDIUM, "exif", make=make, model=model))
    tags = [(tag, kind, exif.get(tag)) for tag, kind in _IFD0.items()]
    tags += [(tag, kind, exif.get_ifd(_EXIF_IFD).get(tag)) for tag, kind in _EXIF.items()]
    for _tag, kind, raw in tags:
        if (value := _text(raw)) is not None:
            found.append(
                fact(kind, _exif_time(value) if kind == "image.taken_at" else value, EXIF_REASON, MEDIUM, "exif")
            )
    if exif.get_ifd(_GPS_IFD):
        found.append(fact("image.has_gps", "true", EXIF_REASON, MEDIUM, "exif"))
    image.draft("L", (64, 64))  # JPEG: decode at a reduced size
    found.append(
        fact("image.dhash", _dhash(image), CONTENT_REASON + " Perceptual hash (dHash, 64 bits).", HIGH, "file")
    )
    return found


def _degrees(value: object, ref: object, negative: str) -> float | None:
    try:
        degrees, minutes, seconds = (float(part) for part in value)  # type: ignore[attr-defined]
    except (TypeError, ValueError, ZeroDivisionError):
        return None
    result = degrees + minutes / 60 + seconds / 3600
    text = _text(ref) or ""
    return -result if text.upper().startswith(negative) else result


def analyse_gps(content: bytes, collected_iso: str) -> list[Observation]:
    """GPS position from EXIF. Runs in the isolated process: pure, no network, no file written."""
    collected = datetime.fromisoformat(collected_iso)
    gps = _open(content).getexif().get_ifd(_GPS_IFD)
    # GPS IFD: 1 LatitudeRef, 2 Latitude, 3 LongitudeRef, 4 Longitude, 5 AltitudeRef, 6 Altitude, 29 DateStamp
    latitude, longitude = _degrees(gps.get(2), gps.get(1), "S"), _degrees(gps.get(4), gps.get(3), "W")
    if latitude is None or longitude is None or not (-90 <= latitude <= 90 and -180 <= longitude <= 180):
        return []
    if latitude == 0 and longitude == 0:  # a blank position some devices write
        return []
    extra: dict[str, object] = {"latitude": round(latitude, 6), "longitude": round(longitude, 6)}
    try:
        altitude = float(gps[6])
        extra["altitude_m"] = round(-altitude if gps.get(5) in (1, b"\x01") else altitude, 1)
    except (KeyError, TypeError, ValueError, ZeroDivisionError):
        pass
    found = [
        Observation(
            "geo.coordinates",
            f"{latitude:.6f},{longitude:.6f}",
            "exif",
            None,
            collected,
            "local",
            MEDIUM,
            GPS_REASON,
            None,
            extra,
        )
    ]
    if (stamp := _text(gps.get(29))) is not None:
        found.append(Observation("geo.gps_date", stamp, "exif", None, collected, "local", MEDIUM, GPS_REASON))
    return found


class _ImagePlugin(Plugin):
    version: ClassVar[str] = "1.0.0"
    author: ClassVar[str] = "VELTRIX OSINT"
    supported_targets: ClassVar[frozenset[TargetType]] = frozenset({TargetType.FILE})
    method: ClassVar[str] = "local"
    media_types: ClassVar[tuple[str, ...]] = IMAGE_TYPES

    def validate(self, target: Target, context: PluginContext) -> None:
        if target.type is not TargetType.FILE or context.require_file().media_type not in IMAGE_TYPES:
            raise ValidationError("this plugin reads images only")

    def health_check(self, context: PluginContext) -> Health:
        try:
            import PIL  # noqa: PLC0415, F401
        except ImportError:  # pragma: no cover - a dependency of the CLI
            return Health(HealthStatus.UNAVAILABLE, "Pillow is not installed")
        return Health(HealthStatus.OK, "offline analysis of added images, in an isolated process")


class ImageMetaPlugin(_ImagePlugin):
    name: ClassVar[str] = "image-meta"
    description: ClassVar[str] = "Image metadata: format, size, camera, software, date, author; perceptual hash."
    module: ClassVar[str] = "image"

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        result: list[Observation] = run_isolated(analyse_image, context.require_file().content, now().isoformat())
        return result


class ImageGpsPlugin(_ImagePlugin):
    name: ClassVar[str] = "image-gps"
    description: ClassVar[str] = "GPS position written in an image's metadata (EXIF), if any."
    module: ClassVar[str] = "geo"

    def execute(self, target: Target, context: PluginContext) -> list[Observation]:
        result: list[Observation] = run_isolated(analyse_gps, context.require_file().content, now().isoformat())
        return result
