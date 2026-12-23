
import unicodedata


MAX_FILENAME_LENGTH = 255

DANGEROUS_EXTENSIONS = {
    ".exe", ".msi", ".msp", ".com",
    ".scr", ".pif", ".bat", ".cmd",
    ".ps1", ".vbs", ".vbe", ".js",
    ".jse", ".wsf", ".wsh", ".hta",
    ".dll", ".cpl", ".lnk", ".reg",
    ".jar", ".apk", ".sh", ".app",
    ".desktop"
}


MACRO_EXTENSIONS = {
    ".docm", ".xlsm", ".pptm",
    ".dotm", ".xltm", ".potm",
    ".ppam", ".xlam"
}


ARCHIVE_EXTENSIONS = {
    ".zip", ".rar", ".7z",
    ".tar", ".gz", ".bz2",
    ".xz", ".iso", ".img"
}


COMMON_DOCUMENT_EXTENSIONS = {
    ".pdf", ".doc", ".docx",
    ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".csv", ".jpg", ".jpeg",
    ".png", ".gif", ".bmp", ".rtf"
}


EXPECTED_MIME_TYPES = {
    ".pdf": {"application/pdf"},
    ".txt": {"text/plain"},
    ".csv": {"text/csv", "text/plain",
             "application/vnd.ms-excel"},
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
    ".png": {"image/png"},
    ".gif": {"image/gif"},
    ".doc": {"application/msword"},
    ".xls": {"application/vnd.ms-excel"},
    ".ppt": {"application/vnd.ms-powerpoint"},
    ".docx": {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    },
    ".xlsx": {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    },
    ".pptx": {
        "application/vnd.openxmlformats-officedocument.presentationml.presentation"
    },
    ".zip": {
        "application/zip",
        "application/x-zip-compressed"
    },
    ".exe": {
        "application/x-msdownload",
        "application/x-dosexec",
        "application/vnd.microsoft.portable-executable"
    }
}


GENERIC_MIME_TYPES = {
    "application/octet-stream",
    "application/unknown",
    "binary/octet-stream"
}



def normalize_filename(filename):
    """Normalize an attachment filename for metadata analysis."""

    if not isinstance(filename, str):
        return ""

    filename = unicodedata.normalize("NFKC", filename)

    return filename.strip()


def extract_extension(filename):
    """Extract the final extension from an attachment filename."""

    filename = normalize_filename(filename)

    if not filename:
        return ""

    # Handle Windows and Unix path separators.
    basename = filename.replace("\\", "/").rsplit("/", 1)[-1]

    # Account for trailing dots and spaces.
    basename = basename.rstrip(" .")

    if "." not in basename:
        return ""

    return "." + basename.rsplit(".", 1)[-1].lower()


def extract_all_extensions(filename):
    """Extract extension-like suffixes from a filename."""

    filename = normalize_filename(filename)

    if not filename:
        return []

    basename = filename.replace("\\", "/").rsplit("/", 1)[-1]
    basename = basename.rstrip(" .")

    parts = basename.split(".")

    if len(parts) < 2:
        return []

    return [
        "." + part.lower()
        for part in parts[1:]
        if part
    ]


def build_attachment_metadata(filename, content_type):
    """Build attachment metadata without accessing file contents."""

    normalized = normalize_filename(filename)

    if not isinstance(content_type, str):
        content_type = ""

    content_type = content_type.split(";", 1)[0].strip().lower()

    return {
        "filename": normalized[:MAX_FILENAME_LENGTH],
        "extension": extract_extension(normalized),
        "extensions": extract_all_extensions(normalized),
        "content_type": content_type or "application/octet-stream",
        "filename_missing": not bool(normalized),
        "filename_too_long": len(normalized) > MAX_FILENAME_LENGTH
    }


def detect_double_extension(filename):
    """Detect document extensions hiding dangerous extensions."""

    extensions = extract_all_extensions(filename)

    if len(extensions) < 2:
        return False

    final_extension = extensions[-1]

    if final_extension not in DANGEROUS_EXTENSIONS:
        return False

    return any(
        extension in COMMON_DOCUMENT_EXTENSIONS
        for extension in extensions[:-1]
    )


def detect_mime_mismatch(extension, content_type):
    """Compare the extension with the declared MIME type."""

    if not isinstance(extension, str):
        return False

    if not isinstance(content_type, str):
        return False

    extension = extension.lower()

    content_type = (
        content_type.split(";", 1)[0]
        .strip()
        .lower()
    )

    if not content_type:
        return False

    if content_type in GENERIC_MIME_TYPES:
        return False

    expected_types = EXPECTED_MIME_TYPES.get(extension)

    if not expected_types:
        return False

    return content_type not in expected_types


def detect_suspicious_filename(filename):
    """Identify potentially deceptive filename characteristics."""

    findings = []

    if not isinstance(filename, str) or not filename.strip():
        return ["Attachment filename is missing"]

    normalized = normalize_filename(filename)

    if len(normalized) > MAX_FILENAME_LENGTH:
        findings.append("Excessively long attachment filename")

    if any(
        unicodedata.category(character) in {"Cc", "Cf"}
        for character in filename
    ):
        findings.append(
            "Filename contains hidden or control characters"
        )

    if "/" in normalized or "\\" in normalized:
        findings.append(
            "Filename contains path separators"
        )

    if "     " in normalized:
        findings.append(
            "Filename contains excessive whitespace"
        )

    if filename.endswith((".", " ")):
        findings.append(
            "Filename contains trailing dots or spaces"
        )

    if ":" in normalized:
        findings.append(
            "Filename contains a colon"
        )

    if normalized != filename.strip():
        findings.append(
            "Filename contains Unicode compatibility characters"
        )

    return findings


def analyze_attachment(filename, content_type):
    """Analyze attachment metadata without opening its contents."""

    metadata = build_attachment_metadata(
        filename,
        content_type
    )

    extension = metadata["extension"]
    mime_type = metadata["content_type"]

    findings = []
    risk_score = 0

    # Dangerous executable or script.
    if extension in DANGEROUS_EXTENSIONS:

        findings.append(
            "Potentially dangerous file extension"
        )

        risk_score += 60

    # Macro-enabled documents.
    if extension in MACRO_EXTENSIONS:

        findings.append(
            "Macro-enabled document"
        )

        risk_score += 35

    # Archives require additional inspection.
    if extension in ARCHIVE_EXTENSIONS:

        findings.append(
            "Archive attachment requires caution"
        )

        risk_score += 15

    # Deceptive double extensions.
    if detect_double_extension(filename):

        findings.append(
            "Deceptive double file extension"
        )

        risk_score += 30

    # Declared MIME type mismatch.
    if detect_mime_mismatch(extension, mime_type):

        findings.append(
            "File extension and MIME type mismatch"
        )

        risk_score += 30

    # Suspicious filename characteristics.
    filename_findings = detect_suspicious_filename(
        filename
    )

    findings.extend(filename_findings)

    risk_score += min(
        len(filename_findings) * 10,
        30
    )

    # Missing file extension.
    if not extension and not metadata["filename_missing"]:

        findings.append(
            "Attachment has no file extension"
        )

        risk_score += 10

    risk_score = min(risk_score, 100)

    if risk_score >= 60:
        risk_level = "High Risk"

    elif risk_score >= 30:
        risk_level = "Medium Risk"

    else:
        risk_level = "Low Risk"

    return {
        **metadata,
        "findings": findings,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "is_suspicious": bool(findings)
    }
