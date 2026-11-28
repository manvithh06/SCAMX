"""Screenshot OCR with defensive image handling.

Threat model for an image upload:

* **Decompression bombs** - a 10 KB PNG can expand to gigabytes of pixels.
  Pillow's own `MAX_IMAGE_PIXELS` guard is enabled and we additionally reject
  oversized dimensions before any pixel work happens.
* **Format confusion** - the declared content type is not trusted. The format is
  taken from Pillow's own detection after `verify()`.
* **Embedded content** - EXIF, ICC profiles and embedded payloads are discarded;
  we re-encode to a plain RGB bitmap before OCR and never persist the original
  unless `STORE_SCREENSHOTS` is explicitly enabled.
* **Untrusted output** - extracted text is data, never instructions. It is
  returned for the user to review and confirm before classification.

If Tesseract or its language data is absent, OCR reports itself unavailable with
an actionable message rather than failing the request.
"""
from __future__ import annotations

import io
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

from app.core.config import get_settings

logger = logging.getLogger(__name__)

ALLOWED_FORMATS: frozenset[str] = frozenset({"PNG", "JPEG", "WEBP"})
ALLOWED_CONTENT_TYPES: frozenset[str] = frozenset(
    {"image/png", "image/jpeg", "image/jpg", "image/webp"}
)

# Hard ceilings applied before decoding.
MAX_PIXELS = 40_000_000          # ~40 MP
MAX_DIMENSION = 12_000           # px per side
# Downscale target: OCR gains nothing above this and it bounds CPU time.
# 1800px keeps message screenshots fully legible while cutting Tesseract's
# work roughly in half compared with 2600px on small cloud instances.
OCR_MAX_DIMENSION = 1_800


@dataclass(slots=True)
class OcrResult:
    available: bool = False
    success: bool = False
    text: str = ""
    # Mean per-word confidence reported by Tesseract, 0-100. Not a scam score.
    mean_confidence: float | None = None
    word_count: int = 0
    # Tesseract language models used for this extraction, e.g. ("eng", "hin").
    languages: tuple[str, ...] = ()

    image_format: str | None = None
    width: int | None = None
    height: int | None = None

    error: str | None = None
    unavailable_reason: str | None = None
    notes: list[str] = field(default_factory=list)


# Tesseract models tried, in order. English is required; Hindi and Kannada
# are used when their language data is installed (scripts/setup_ocr.sh).
OCR_LANGUAGES: tuple[str, ...] = ("eng", "hin", "kan")


def ocr_languages() -> tuple[str, ...]:
    """The OCR languages whose data is installed, English first."""
    tess = _tessdata_dir()
    if tess is None:
        return ()
    return tuple(lang for lang in OCR_LANGUAGES if (tess / f"{lang}.traineddata").exists())


def _tessdata_dir() -> Path | None:
    settings = get_settings()
    path = settings.tessdata_path
    return path if path.is_dir() and (path / "eng.traineddata").exists() else None


def ocr_status() -> tuple[bool, str | None]:
    """Whether OCR can run here, and why not when it cannot."""
    settings = get_settings()
    if not settings.ocr_enabled:
        return False, "OCR is disabled by configuration (OCR_ENABLED=false)."

    try:
        import pytesseract
        from PIL import Image  # noqa: F401
    except ImportError as exc:
        return False, f"OCR dependencies are not installed: {exc}"

    try:
        env = os.environ.copy()
        tess = _tessdata_dir()
        if tess:
            env["TESSDATA_PREFIX"] = str(tess)
        version = pytesseract.get_tesseract_version()
    except Exception as exc:  # noqa: BLE001 - binary missing or not executable
        return False, (
            "The Tesseract binary was not found or could not run "
            f"({exc}). Install it with your package manager, e.g. "
            "'sudo pacman -S tesseract' or 'apt install tesseract-ocr'."
        )

    if _tessdata_dir() is None:
        installed = os.environ.get("TESSDATA_PREFIX", "(unset)")
        return False, (
            "Tesseract "
            f"{version} is installed but English language data was not found in "
            f"{get_settings().tessdata_path} (TESSDATA_PREFIX={installed}). "
            "Run scripts/setup_ocr.sh to download eng.traineddata."
        )
    return True, None


def extract_text(image_bytes: bytes, declared_content_type: str | None = None) -> OcrResult:
    """Validate, decode and OCR an uploaded image.

    Returns a populated `OcrResult` in every case - validation failures and a
    missing OCR engine are reported in-band, not raised, so the API can return a
    useful partial result.
    """
    result = OcrResult()

    available, reason = ocr_status()
    result.available = available
    result.unavailable_reason = reason

    if declared_content_type and declared_content_type.lower() not in ALLOWED_CONTENT_TYPES:
        result.error = (
            f"Unsupported content type '{declared_content_type}'. "
            "Upload a PNG, JPEG or WebP image."
        )
        return result

    if not image_bytes:
        result.error = "The uploaded file was empty."
        return result

    try:
        from PIL import Image, UnidentifiedImageError

        Image.MAX_IMAGE_PIXELS = MAX_PIXELS

        # Pass 1: verify() checks structural integrity without decoding pixels,
        # and consumes the file object, so a second open is required to use it.
        try:
            probe = Image.open(io.BytesIO(image_bytes))
            probe.verify()
        except UnidentifiedImageError:
            result.error = (
                "The file is not a recognisable image. Upload a PNG, JPEG or WebP."
            )
            return result
        except Exception as exc:  # noqa: BLE001
            result.error = f"The image failed an integrity check: {exc}"
            return result

        fmt = (probe.format or "").upper()
        result.image_format = fmt or None
        if fmt not in ALLOWED_FORMATS:
            result.error = (
                f"Image format '{fmt or 'unknown'}' is not supported. "
                "Use PNG, JPEG or WebP."
            )
            return result

        # Pass 2: real open for pixel access.
        image = Image.open(io.BytesIO(image_bytes))
        width, height = image.size
        result.width, result.height = width, height

        if width > MAX_DIMENSION or height > MAX_DIMENSION:
            result.error = (
                f"Image is {width}x{height}px, which exceeds the "
                f"{MAX_DIMENSION}px per-side limit."
            )
            return result
        if width * height > MAX_PIXELS:
            result.error = (
                f"Image contains {width * height:,} pixels, above the "
                f"{MAX_PIXELS:,} limit."
            )
            return result

        # Flatten to RGB. This drops EXIF, ICC profiles, alpha channels and any
        # embedded payload, and normalises palette/CMYK inputs for OCR.
        image = image.convert("RGB")

        if max(image.size) > OCR_MAX_DIMENSION:
            ratio = OCR_MAX_DIMENSION / max(image.size)
            new_size = (max(1, int(width * ratio)), max(1, int(height * ratio)))
            image = image.resize(new_size, Image.LANCZOS)
            result.notes.append(
                f"Image downscaled from {width}x{height} to "
                f"{new_size[0]}x{new_size[1]} for text extraction."
            )
    except Exception as exc:  # noqa: BLE001
        logger.exception("Image decoding failed")
        result.error = f"The image could not be decoded: {exc}"
        return result

    if not available:
        return result

    # --- OCR ---
    try:
        import pytesseract

        tess = _tessdata_dir()
        if tess:
            # pytesseract reads this from the environment at call time.
            os.environ["TESSDATA_PREFIX"] = str(tess)

        # psm 6: assume a uniform block of text, which suits screenshots of
        # messages far better than Tesseract's default page segmentation.
        config = "--oem 3 --psm 6"
        lang, data = _best_language_pass(pytesseract, image, config)
        result.languages = tuple(lang.split("+"))
        words: list[str] = []
        confidences: list[float] = []
        for text, conf in zip(data.get("text", []), data.get("conf", [])):
            token = (text or "").strip()
            if not token:
                continue
            words.append(token)
            try:
                c = float(conf)
            except (TypeError, ValueError):
                continue
            if c >= 0:
                confidences.append(c)

        # Rebuild lines rather than joining every word with a space, so that
        # message structure (and therefore URL integrity) survives.
        # Lines are rebuilt from the same pass that produced the confidences,
        # rather than running Tesseract a second time for plain text.
        result.text = _lines_from_data(data)[: get_settings().max_text_length]
        result.word_count = len(words)
        result.mean_confidence = (
            round(sum(confidences) / len(confidences), 2) if confidences else None
        )
        result.success = True

        if not result.text:
            result.notes.append(
                "No readable text was found in the image. If the screenshot is "
                "low-resolution or heavily compressed, try a sharper capture."
            )
        elif result.mean_confidence is not None and result.mean_confidence < 60:
            result.notes.append(
                f"Text recognition confidence is low ({result.mean_confidence:.0f}%). "
                "Review and correct the extracted text before relying on the result."
            )
    except Exception as exc:  # noqa: BLE001
        logger.exception("OCR failed")
        result.error = f"Text extraction failed: {exc}"

    return result


def _mean_confidence(data: dict) -> float:
    values = []
    for text, conf in zip(data.get("text", []), data.get("conf", [])):
        if not (text or "").strip():
            continue
        try:
            c = float(conf)
        except (TypeError, ValueError):
            continue
        if c >= 0:
            values.append(c)
    return sum(values) / len(values) if values else 0.0


def _lines_from_data(data: dict) -> str:
    """Rebuild the text, line by line, from `image_to_data` output."""
    lines: dict[tuple[int, int, int], list[str]] = {}
    keys = zip(
        data.get("block_num", []), data.get("par_num", []), data.get("line_num", []),
        data.get("text", []),
    )
    for block, par, line, text in keys:
        token = (text or "").strip()
        if token:
            lines.setdefault((block, par, line), []).append(token)
    return "\n".join(" ".join(words) for _, words in sorted(lines.items()))


# Below this mean confidence an English-only read is treated as a failed read,
# usually because the text is in another script.
_ENGLISH_OK = 70.0


def _best_language_pass(pytesseract, image, config: str) -> tuple[str, dict]:  # noqa: ANN001
    """Pick the language models that read this image best, cheaply.

    Most screenshots are English, so the first pass loads only the English
    model - the fastest read. Only when that read is poor (Devanagari or
    Kannada read as Latin comes out low-confidence) are the Hindi and Kannada
    models loaded, and the more confident read wins. One Tesseract call per
    pass; an English screenshot costs exactly one.
    """
    from app.analyzers.language import detect_language

    installed = ocr_languages() or ("eng",)
    english = pytesseract.image_to_data(
        image, lang="eng", config=config, output_type=pytesseract.Output.DICT
    )
    indic = [lang for lang in installed if lang != "eng"]
    if not indic or _mean_confidence(english) >= _ENGLISH_OK:
        return "eng", english

    multi_lang = "+".join([*indic, "eng"])
    multi = pytesseract.image_to_data(
        image, lang=multi_lang, config=config, output_type=pytesseract.Output.DICT
    )
    detected = detect_language(_lines_from_data(multi))
    # A native-script read keeps that script's model first; it reads Indic
    # glyphs better than the mixed pass ordering would.
    focused = {"hi": "hin+eng", "kn": "kan+eng"}.get(detected.code)
    if focused and focused.split("+")[0] in installed:
        second = pytesseract.image_to_data(
            image, lang=focused, config=config, output_type=pytesseract.Output.DICT
        )
        if _mean_confidence(second) >= _mean_confidence(multi):
            return focused, second
    if _mean_confidence(multi) >= _mean_confidence(english):
        return multi_lang, multi
    return "eng", english
