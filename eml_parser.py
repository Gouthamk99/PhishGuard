from attachment_analyzer import analyze_attachment
from html_email_parser import extract_html_content
from email import policy
from email.parser import BytesParser


MAX_EML_SIZE = 1024 * 1024
MAX_BODY_LENGTH = 20000
MAX_MIME_PARTS = 100
MAX_ATTACHMENTS = 25

class EMLParseError(ValueError):
    """Raised when an EML file cannot be safely processed."""
    pass


def validate_eml_file(filename, file_data):

    if not isinstance(filename, str):
        raise EMLParseError("Invalid filename.")

    if not filename.lower().endswith(".eml"):
        raise EMLParseError(
            "Only .eml files are supported."
        )

    if not isinstance(file_data, bytes):
        raise EMLParseError("Invalid file content.")

    if not file_data:
        raise EMLParseError("The email file is empty.")

    if len(file_data) > MAX_EML_SIZE:
        raise EMLParseError(
            "Email file exceeds the 1 MB size limit."
        )


def decode_text_part(part):

    payload = part.get_payload(decode=True)

    if payload is None:
        return ""

    charset = part.get_content_charset() or "utf-8"

    try:
        return payload.decode(
            charset,
            errors="replace"
        )

    except (LookupError, UnicodeError):

        return payload.decode(
            "utf-8",
            errors="replace"
        )


def parse_eml(filename, file_data):

    validate_eml_file(filename, file_data)

    try:
        message = BytesParser(
            policy=policy.default
        ).parsebytes(file_data)

    except (ValueError, TypeError, RecursionError) as exc:

        raise EMLParseError(
            "Unable to parse email file."
        ) from exc

    recognized_headers = (
        "From",
        "To",
        "Subject",
        "Date",
        "Message-ID",
        "MIME-Version"
    )

    if not any(
        message.get(name) is not None
        for name in recognized_headers
    ):
        raise EMLParseError(
            "No recognizable email headers found."
        )
    if message.defects:
        raise EMLParseError(
            "Malformed email structure."
        )

    for name in ("From", "Reply-To", "Subject"):

        values = message.get_all(name, [])

        if len(values) > 1:
            raise EMLParseError(
                f"Duplicate {name} header."
            )

        for value in values:

            if getattr(value, "defects", ()):
                raise EMLParseError(
                    f"Malformed {name} header."
                )

            if "\r" in str(value) or "\n" in str(value):
                raise EMLParseError(
                    f"Invalid {name} header."
                )
    headers = {
        "from": str(message.get("From", "")),
        "to": str(message.get("To", "")),
        "subject": str(message.get("Subject", "")),
        "reply_to": str(message.get("Reply-To", "")),
        "date": str(message.get("Date", "")),
        "message_id": str(message.get("Message-ID", ""))
    }

    plain_parts = []
    html_parts = []
    attachments = []

    stack = [message]
    part_count = 0
    body_length = 0

    while stack:

        part = stack.pop()
        part_count += 1
        if part.defects:
            raise EMLParseError(
                "Malformed MIME part."
            )

        if part_count > MAX_MIME_PARTS:
            raise EMLParseError(
                "Email contains too many MIME parts."
            )
        # Identify attachments and attached emails.
        filename = part.get_filename()

        is_attachment = (
            part.get_content_disposition() == "attachment"
            or filename is not None
            or part.get_content_maintype() == "message"
        )

        if is_attachment:

            if len(attachments) >= MAX_ATTACHMENTS:
                raise EMLParseError(
                    "Email contains too many attachments."
                )

            attachment_result = analyze_attachment(
                filename or "",
                part.get_content_type()
            )

            attachments.append(attachment_result)

            # Do not decode, extract or traverse
            # the attachment contents.
            continue


        if part.is_multipart():

            stack.extend(
                reversed(list(part.iter_parts()))
            )

            continue

        content_type = part.get_content_type()


        if content_type not in (
            "text/plain",
            "text/html"
        ):
            continue

        content = decode_text_part(part)
        if part.defects:
            raise EMLParseError(
                "Malformed MIME encoding."
            )

        body_length += len(content)

        if body_length > MAX_BODY_LENGTH:
            raise EMLParseError(
                "Decoded email body exceeds analysis limit."
            )

        if content_type == "text/plain":
            plain_parts.append(content)

        elif content_type == "text/html":
            html_parts.append(content)

    html_text = "\n".join(html_parts)

    html_result = extract_html_content(html_text)
    if len(html_result["urls"]) > 200:
        raise EMLParseError(
            "Email contains too many embedded URLs."
        )


    return {
        "headers": headers,
        "plain_text": "\n".join(plain_parts),
        "html_text": html_text,
        "html_visible_text": html_result["text"],
        "html_urls": html_result["urls"],
        "mime_part_count": part_count,
        "attachments": attachments,
        "attachment_count": len(attachments),
        "suspicious_attachment_count": sum(
            1 for attachment in attachments
            if attachment["is_suspicious"]
        )
    }
