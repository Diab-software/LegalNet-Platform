import io
import json
import os
import shutil
import subprocess
import zipfile
import xml.etree.ElementTree as ET
from pathlib import PurePosixPath

from PIL import Image
from pypdf import PdfReader


MAX_BYTES = 15 * 1024 * 1024
MAX_IMAGE_PIXELS = 40_000_000
MAX_DOCX_ENTRIES = 500
MAX_DOCX_UNCOMPRESSED = 60 * 1024 * 1024
MAX_DOCX_RATIO = 100

IMAGE_FORMATS = {
    ".png": "PNG",
    ".jpg": "JPEG",
    ".jpeg": "JPEG",
    ".webp": "WEBP",
}

MEDIA_RULES = {
    ".mp3": ({"mp3"}, {"audio"}),
    ".m4a": ({"mov", "mp4", "m4a", "3gp", "3g2", "mj2"}, {"audio"}),
    ".mp4": ({"mov", "mp4", "m4a", "3gp", "3g2", "mj2"}, {"video"}),
    ".wav": ({"wav"}, {"audio"}),
    ".ogg": ({"ogg"}, {"audio"}),
    ".webm": ({"matroska", "webm"}, {"audio", "video"}),
    ".aac": ({"aac"}, {"audio"}),
}


class AttachmentValidationError(ValueError):
    pass


def reject(message):
    raise AttachmentValidationError(message)


def validate_image(data, extension):
    try:
        with Image.open(io.BytesIO(data)) as image:
            actual_format = image.format
            width, height = image.size

            if width <= 0 or height <= 0:
                reject("أبعاد الصورة غير صالحة.")

            if width * height > MAX_IMAGE_PIXELS:
                reject("أبعاد الصورة تتجاوز الحد المسموح.")

            image.verify()

        if actual_format != IMAGE_FORMATS[extension]:
            reject("محتوى الصورة لا يطابق امتداد الملف.")

        with Image.open(io.BytesIO(data)) as image:
            image.load()

    except AttachmentValidationError:
        raise
    except Exception as exc:
        reject("الصورة تالفة أو غير صالحة للفحص: " + type(exc).__name__)


def validate_pdf(data):
    if not data.startswith(b"%PDF-"):
        reject("توقيع ملف PDF غير صحيح.")

    try:
        reader = PdfReader(io.BytesIO(data), strict=True)

        if reader.is_encrypted:
            reject("ملفات PDF المشفرة غير مقبولة.")

        if len(reader.pages) < 1:
            reject("ملف PDF لا يحتوي على صفحات.")

        # Force parsing of page tree and page metadata.
        _ = reader.pages[0].mediabox

    except AttachmentValidationError:
        raise
    except Exception as exc:
        reject("ملف PDF تالف أو غير صالح: " + type(exc).__name__)


def validate_docx(data):
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()

            if not entries or len(entries) > MAX_DOCX_ENTRIES:
                reject("عدد مكونات مستند DOCX غير مقبول.")

            total_size = 0

            for entry in entries:
                name = entry.filename
                path = PurePosixPath(name)

                if path.is_absolute() or ".." in path.parts:
                    reject("المستند يحتوي على مسار داخلي غير آمن.")

                if entry.flag_bits & 0x1:
                    reject("المستند يحتوي على مكونات مشفرة.")

                total_size += entry.file_size

                if total_size > MAX_DOCX_UNCOMPRESSED:
                    reject("الحجم الداخلي للمستند كبير جداً.")

                if entry.file_size:
                    if entry.compress_size == 0:
                        reject("نسبة ضغط غير مقبولة.")

                    ratio = entry.file_size / entry.compress_size
                    if ratio > MAX_DOCX_RATIO:
                        reject("نسبة ضغط مشبوهة.")

                if name.lower().endswith("vbaproject.bin"):
                    reject("مستندات Office المحتوية على ماكرو غير مقبولة.")

            names = set(archive.namelist())

            required = {
                "[Content_Types].xml",
                "word/document.xml",
            }

            if not required.issubset(names):
                reject("بنية مستند DOCX غير مكتملة.")

            bad_entry = archive.testzip()
            if bad_entry is not None:
                reject("يوجد مكون تالف داخل مستند DOCX.")

            content_types = archive.read("[Content_Types].xml")
            document_xml = archive.read("word/document.xml")

            for xml_data in (content_types, document_xml):
                if not xml_data or len(xml_data) > 5 * 1024 * 1024:
                    reject("مكون XML داخل المستند غير صالح.")

                upper_xml = xml_data.upper()
                if b"<!DOCTYPE" in upper_xml or b"<!ENTITY" in upper_xml:
                    reject("تعريفات XML الخارجية أو الكيانات غير مقبولة.")

            types_root = ET.fromstring(content_types)
            document_root = ET.fromstring(document_xml)

            if types_root.tag != (
                "{http://schemas.openxmlformats.org/"
                "package/2006/content-types}Types"
            ):
                reject("ملف أنواع محتويات DOCX غير صحيح.")

            if document_root.tag != (
                "{http://schemas.openxmlformats.org/"
                "wordprocessingml/2006/main}document"
            ):
                reject("بنية مستند Word الداخلية غير صحيحة.")

            body = document_root.find(
                "{http://schemas.openxmlformats.org/"
                "wordprocessingml/2006/main}body"
            )

            if body is None:
                reject("مستند Word لا يحتوي على جسم المستند.")

    except AttachmentValidationError:
        raise
    except Exception as exc:
        reject("ملف DOCX تالف أو غير صالح: " + type(exc).__name__)


def validate_doc(data):
    ole_signature = bytes.fromhex("D0CF11E0A1B11AE1")

    if not data.startswith(ole_signature):
        reject("توقيع ملف DOC غير صحيح.")

    # This confirms the OLE container signature only;
    # it does not prove the document is harmless or fully valid.


def validate_text(data):
    if b"\x00" in data:
        reject("الملف النصي يحتوي على بيانات ثنائية.")

    decoded = None

    for encoding in ("utf-8-sig", "utf-16", "utf-16-le", "utf-16-be"):
        try:
            decoded = data.decode(encoding)
            break
        except UnicodeError:
            continue

    if decoded is None:
        reject("ترميز الملف النصي غير مدعوم.")

    for char in decoded:
        code = ord(char)

        if code < 32 and char not in "\t\n\r\f":
            reject("الملف النصي يحتوي على محارف تحكم غير مقبولة.")


def validate_media(data, extension):
    executable = shutil.which("ffprobe")

    if not executable:
        reject("فحص ملفات الصوت والفيديو غير متاح على هذا الخادم.")

    command = [
        executable,
        "-v", "error",
        "-show_entries", "format=format_name:stream=codec_type",
        "-of", "json",
        "-probesize", "5000000",
        "-analyzeduration", "5000000",
        "-max_alloc", "67108864",
        "-protocol_whitelist", "pipe",
        "-i", "pipe:0",
    ]

    try:
        result = subprocess.run(
            command,
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=8,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        reject("انتهت مهلة فحص ملف الوسائط.")
    except Exception as exc:
        reject("تعذر فحص ملف الوسائط: " + type(exc).__name__)

    if result.returncode != 0:
        reject("ملف الصوت أو الفيديو تالف أو غير صالح.")

    try:
        metadata = json.loads(result.stdout.decode("utf-8"))
        format_names = set(
            metadata.get("format", {}).get("format_name", "").split(",")
        )
        stream_types = {
            stream.get("codec_type")
            for stream in metadata.get("streams", [])
        }
    except Exception:
        reject("تعذر قراءة بيانات ملف الوسائط.")

    allowed_formats, allowed_streams = MEDIA_RULES[extension]

    if not format_names.intersection(allowed_formats):
        reject("صيغة الوسائط لا تطابق امتداد الملف.")

    if not stream_types.intersection(allowed_streams):
        reject("نوع المسار داخل ملف الوسائط غير مناسب.")

    if extension == ".mp4" and "video" not in stream_types:
        reject("ملف MP4 لا يحتوي على مسار فيديو.")


def validate_community_attachment(filename, content, declared_content_type=None):
    if not isinstance(content, bytes):
        reject("محتوى الملف غير صالح.")

    if not content:
        reject("لا يمكن رفع ملف فارغ.")

    if len(content) > MAX_BYTES:
        reject("حجم الملف يتجاوز الحد المسموح.")

    safe_name = os.path.basename((filename or "").replace("\\", "/"))
    extension = os.path.splitext(safe_name)[1].lower()

    allowed = {
        ".pdf", ".docx",
        ".png", ".jpg", ".jpeg", ".webp",
        ".txt", ".mp3", ".m4a", ".mp4",
        ".wav", ".ogg", ".webm", ".aac",
    }

    if extension not in allowed:
        reject("امتداد الملف غير مسموح.")

    if extension in IMAGE_FORMATS:
        validate_image(content, extension)

    elif extension == ".pdf":
        validate_pdf(content)

    elif extension == ".docx":
        validate_docx(content)


    elif extension == ".txt":
        validate_text(content)

    elif extension in MEDIA_RULES:
        validate_media(content, extension)

    return {
        "filename": safe_name,
        "extension": extension,
        "size_bytes": len(content),
    }
