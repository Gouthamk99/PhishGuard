import re
import ipaddress
from urllib.parse import urlparse, unquote
from email import policy
from email.parser import Parser
from difflib import SequenceMatcher

TRUSTED_BRANDS = {
    "paypal": ["paypal.com"],
    "google": ["google.com", "gmail.com"],
    "microsoft": ["microsoft.com", "outlook.com", "live.com"],
    "amazon": ["amazon.com", "amazon.in"],
    "apple": ["apple.com", "icloud.com"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com"],
    "instagram": ["instagram.com"],
    "hdfc": ["hdfcbank.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi"]
}

def extract_email_headers(email_text):

    header_names = {
        "from": "From",
        "to": "To",
        "reply_to": "Reply-To",
        "subject": "Subject",
        "date": "Date",
        "return_path": "Return-Path",
        "message_id": "Message-ID"
    }

    headers = dict.fromkeys(header_names, "")

    normalized = email_text.replace(
        "\r\n", "\n"
    ).replace("\r", "\n")

    header_block, separator, _ = normalized.partition("\n\n")

    # Require a separate header block.
    if not separator:
        return headers

    lines = header_block.splitlines()

    if not lines:
        return headers

    # Reject malformed header blocks.
    for index, line in enumerate(lines):

        if line.startswith((" ", "\t")):

            if index == 0:
                return headers

            continue

        if not re.match(r"^[!-9;-~]+:", line):
            return headers

    try:

        message = Parser(
            policy=policy.default
        ).parsestr(
            header_block + "\n\n",
            headersonly=True
        )

        if message.defects:
            return headers

        for key, name in header_names.items():

            values = message.get_all(name, [])

            # Ignore duplicate or malformed headers.
            if len(values) != 1:
                continue

            value = values[0]

            if getattr(value, "defects", ()):
                continue

            if key in ("from", "reply_to"):

                if len(getattr(value, "addresses", ())) != 1:
                    continue

            headers[key] = str(value)

    except (ValueError, TypeError, IndexError):
        return dict.fromkeys(header_names, "")

    return headers


def extract_email_address(header_value):

    if not header_value:
        return ""

    try:

        message = Parser(
            policy=policy.default
        ).parsestr(
            "From: " + header_value + "\n\n",
            headersonly=True
        )

        header = message["From"]

        if header is None or header.defects:
            return ""

        if len(header.addresses) != 1:
            return ""

        address = header.addresses[0].addr_spec

        if not extract_email_domain(address):
            return ""

        return address.strip().lower()

    except (ValueError, TypeError, IndexError):
        return ""


def extract_email_domain(email_address):

    if email_address.count("@") != 1:
        return ""

    local_part, domain = email_address.rsplit("@", 1)

    if not local_part or not domain:
        return ""

    if any(char.isspace() for char in email_address):
        return ""

    domain = domain.lower().rstrip(".")

    # Handle IP-based domains.
    ip_candidate = domain.strip("[]")

    if ip_candidate.startswith("ipv6:"):
        ip_candidate = ip_candidate[5:]

    try:
        return str(ipaddress.ip_address(ip_candidate))
    except ValueError:
        pass

    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return ""

    if len(domain) > 253:
        return ""

    labels = domain.split(".")

    if len(labels) < 2:
        return ""

    for label in labels:

        if not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
            label
        ):
            return ""

    return domain


def detect_reply_to_mismatch(headers):

    sender = extract_email_address(
        headers.get("from", "")
    )

    reply_to = extract_email_address(
        headers.get("reply_to", "")
    )

    sender_domain = extract_email_domain(sender)

    reply_to_domain = extract_email_domain(reply_to)

    if not sender_domain or not reply_to_domain:
        return False

    return sender_domain != reply_to_domain

def detect_suspicious_sender_domain(domain):

    flags = []

    if not domain:
        return flags

    domain = domain.strip().lower()

    if not domain:
        return flags

    # Check for IP-based domains
    try:
        ipaddress.ip_address(domain.strip("[]"))
        flags.append("IP-based sender domain")

    except ValueError:
        pass

    # Check for excessive domain length
    if len(domain) > 50:
        flags.append("Unusually long sender domain")

    # Check for excessive hyphens
    hyphen_count = sum(
    label[4:].count("-")
    if label.startswith("xn--")
    else label.count("-")
    for label in domain.split(".")
    )

    if hyphen_count >= 3:
        flags.append("Excessive hyphens in sender domain")

    # Check for multiple domain labels
    if domain.count(".") >= 4:
        flags.append("Multiple domain labels")

    # Check for Punycode
    if any(label.startswith("xn--") for label in domain.split(".")):
        flags.append("Punycode sender domain")

    # Check for suspicious keywords
    suspicious_keywords = [
        "verify",
        "login",
        "secure",
        "account",
        "update",
        "password",
        "banking"
    ]

    domain_words = re.split(r"[.-]", domain)

    detected_keywords = [
        keyword
        for keyword in suspicious_keywords
        if keyword in domain_words
    ]

    if len(detected_keywords) >= 2:
        flags.append("Multiple suspicious keywords in sender domain")

    return flags

def normalize_lookalike(text):

    replacements = str.maketrans({
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t"
    })

    return text.lower().translate(replacements)

def detect_domain_impersonation(domain):

    flags = []

    if not domain:
        return flags

    domain = domain.strip().lower().rstrip(".")

    if not domain:
        return flags

    # Check trusted domains and their subdomains
    for trusted_domains in TRUSTED_BRANDS.values():

        for trusted_domain in trusted_domains:

            if (
                domain == trusted_domain
                or domain.endswith("." + trusted_domain)
            ):
                return flags

    # Extract candidate brand names
    labels = domain.split(".")

    candidates = labels[:-1]

    for candidate in candidates:

        normalized = normalize_lookalike(candidate)

        for brand in TRUSTED_BRANDS:

            flag = ""

            # Exact brand or character substitution
            if normalized == brand:

                flag = f"Possible {brand} domain impersonation"

            # Brand embedded in an unrelated domain
            elif brand in normalized.split("-"):

                flag = f"Possible {brand} domain impersonation"

            # Similar-looking domain name
            elif len(brand) >= 5:

                similarity = SequenceMatcher(
                    None,
                    normalized,
                    brand
                ).ratio()

                if similarity >= 0.85:

                    flag = f"Possible {brand} typosquatting"

            if flag and flag not in flags:

                flags.append(flag)

    return flags

def extract_urls(email_text):

    url_pattern = r"https?://[^\s<>\"']*"

    urls = re.findall(
        url_pattern,
        email_text,
        re.IGNORECASE
    )

    return urls


def normalize_url_hostname(hostname):

    if not hostname:
        return ""

    hostname = hostname.lower().rstrip(".")

    # Handle IPv4 and IPv6 addresses.
    try:
        return str(ipaddress.ip_address(hostname))
    except ValueError:
        pass

    # Convert internationalized domains to ASCII.
    hostname = hostname.encode("idna").decode("ascii")

    if len(hostname) > 253:
        raise ValueError("Hostname is too long")

    for label in hostname.split("."):
        if not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
            label
        ):
            raise ValueError("Invalid hostname")

    return hostname


def analyze_single_url(url):

    findings = []

    result = {
        "url": url,
        "hostname": "",
        "scheme": "",
        "port": None,
        "findings": findings,
        "is_suspicious": False
    }

    shorteners = {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "ow.ly",
        "cutt.ly"
    }

    suspicious_keywords = [
        "verify",
        "password",
        "security",
        "confirm",
        "login",
        "update",
        "account",
        "banking"
    ]

    # 1. Parse and validate URL structure.
    try:
        parsed = urlparse(url)

        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError("Unsupported URL scheme")

        if not parsed.hostname:
            raise ValueError("Missing hostname")

        hostname = normalize_url_hostname(
            parsed.hostname
        )

        port = parsed.port

        result["hostname"] = hostname
        result["scheme"] = parsed.scheme.lower()
        result["port"] = port

    except (ValueError, UnicodeError):
        findings.append("Malformed or invalid URL")
        result["is_suspicious"] = True
        return result

    # 2. Excessive URL length.
    if len(url) > 100:
        findings.append("Excessive URL length")

    # 3. Unencrypted HTTP connection.
    if parsed.scheme.lower() == "http":
        findings.append("Unencrypted HTTP connection")

    # 4. IP-based destination.
    try:
        ipaddress.ip_address(hostname)
        findings.append("IP-based URL destination")
    except ValueError:
        pass

    # 5. URL shortening services.
    if any(
        hostname == domain
        or hostname.endswith("." + domain)
        for domain in shorteners
    ):
        findings.append("URL shortening service detected")

    # 6. Suspicious keywords.
    decoded_url = unquote(url).lower()

    matched_keywords = [
        keyword
        for keyword in suspicious_keywords
        if keyword in decoded_url
    ]

    if matched_keywords:
        findings.append(
            "Suspicious URL keywords: "
            + ", ".join(matched_keywords)
        )

    # 7. Embedded user information.
    if (
        parsed.username is not None
        or parsed.password is not None
    ):
        findings.append(
            "Potentially deceptive URL user information"
        )

    # 8. Unusual destination ports.
    default_port = (
        443 if parsed.scheme.lower() == "https"
        else 80
    )

    if port is not None and port != default_port:
        findings.append(
            f"Non-standard destination port: {port}"
        )

    # 9. Internationalized domain indicators.
    if any(
        label.startswith("xn--")
        for label in hostname.split(".")
    ):
        findings.append(
            "Punycode URL hostname detected"
        )

    # 10. Brand impersonation and typosquatting.
    impersonation_flags = detect_domain_impersonation(
        hostname
    )

    findings.extend(impersonation_flags)

    # 11. Encoded characters in the authority.
    if "%" in parsed.netloc:
        findings.append(
            "Encoded characters in URL authority"
        )

    # 12. Potential double encoding.
    if re.search(r"%25[0-9a-fA-F]{2}", url):
        findings.append(
            "Potential double URL encoding"
        )

    # 13. Encoded control characters.
    if re.search(
        r"%(?:0[0-9a-fA-F]|1[0-9a-fA-F]|7[fF])",
        url
    ):
        findings.append(
            "Encoded control characters detected"
        )

    # 14. Ambiguous URL separators.
    if "\\" in url:
        findings.append(
            "Ambiguous backslash in URL"
        )

    result["is_suspicious"] = bool(findings)

    return result


def analyze_urls(urls):

    results = []
    seen = set()

    for url in urls:

        if url in seen:
            continue

        seen.add(url)

        results.append(
            analyze_single_url(url)
        )

    return results


def inspect_urls(urls):
    return [
        result["url"]
        for result in analyze_urls(urls)
        if result["is_suspicious"]
    ]


def calculate_attachment_risk(attachments=None):
    """Calculate the attachment contribution to email risk."""

    if not attachments:
        return 0

    scores = []

    for attachment in attachments:

        score = attachment.get("risk_score", 0)

        if type(score) is int:

            scores.append(
                max(0, min(score, 100))
            )

    return max(scores, default=0)



def calculate_risk_score(
    urgency,
    credentials,
    suspicious_urls,
    reply_to_mismatch=False,
    sender_domain_flags=None,
    impersonation_flags=None,
    attachments=None
    ):
    score = 0

    # Existing email content indicators.
    score += len(urgency) * 10
    score += len(credentials) * 15
    score += len(suspicious_urls) * 20

    # Existing sender indicators.
    if reply_to_mismatch:
        score += 20

    if sender_domain_flags:
        score += min(
            len(sender_domain_flags) * 10,
            30
        )

    if impersonation_flags:
        score += 35

    # New attachment risk contribution.
    score += calculate_attachment_risk(attachments)

    return min(score, 100)


def classify_risk(score):
    if score >= 60:
        return "High Risk"

    elif score >= 30:
        return "Medium Risk"

    else:
        return "Low Risk"

def process_email(email_text):
    cleaned_text=email_text.lower()

    return cleaned_text


def detect_urgency(cleaned_text):

    urgent_words = [
        "urgent",
        "immediately",
        "account suspended",
        "act now",
        "limited time"
    ]

    detected_words = []

    for word in urgent_words:

        if word in cleaned_text:
            detected_words.append(word)

    return detected_words


def detect_credentials(cleaned_text):

    credential_words = [
        "password",
        "login credentials",
        "verify your account",
        "bank details",
        "credit card"
    ]

    detected_credentials = []

    for word in credential_words:

        if word in cleaned_text:
            detected_credentials.append(word)

    return detected_credentials

def analyze_email(
    email_text,
    extra_urls=None,
    parsed_headers=None,
    attachments=None
):
    if attachments is None:
        attachments = []

    attachment_count = len(attachments)

    suspicious_attachment_count = sum(
        1 for attachment in attachments
        if attachment["is_suspicious"]
    )

    attachment_risk_score = calculate_attachment_risk(
        attachments
    )
    # Existing email analysis
    cleaned_text = process_email(email_text)

    urgency = detect_urgency(cleaned_text)

    credentials = detect_credentials(cleaned_text)

    urls = extract_urls(email_text)

    if extra_urls:
        urls = list(dict.fromkeys(urls + extra_urls))

    url_analysis = analyze_urls(urls)

    suspicious_urls = [
        item["url"]
        for item in url_analysis
        if item["is_suspicious"]
    ]

    # Email header extraction
    if parsed_headers is None:
        headers = extract_email_headers(email_text)
    else:
        headers = parsed_headers

    # Sender and Reply-To extraction
    sender = extract_email_address(
        headers.get("from", "")
    )

    reply_to = extract_email_address(
        headers.get("reply_to", "")
    )

    sender_domain = extract_email_domain(sender)

    reply_to_domain = extract_email_domain(reply_to)

    # Reply-To mismatch detection
    reply_to_mismatch = detect_reply_to_mismatch(headers)

    # Suspicious sender domain detection
    sender_domain_flags = detect_suspicious_sender_domain(
        sender_domain
    )

    # Domain impersonation detection
    impersonation_flags = detect_domain_impersonation(
        sender_domain
    )

    # Advanced risk scoring
    score = calculate_risk_score(
        urgency,
        credentials,
        suspicious_urls,
        reply_to_mismatch,
        sender_domain_flags,
        impersonation_flags,
        attachments=attachments
    )

    risk_level = classify_risk(score)

    return {
        "urgency": urgency,
        "credentials": credentials,
        "urls": urls,
        "suspicious_urls": suspicious_urls,
        "url_analysis": url_analysis,
        "headers": headers,
        "sender": sender,
        "reply_to": reply_to,
        "sender_domain": sender_domain,
        "reply_to_domain": reply_to_domain,
        "reply_to_mismatch": reply_to_mismatch,
        "sender_domain_flags": sender_domain_flags,
        "impersonation_flags": impersonation_flags,
        "attachments": attachments,
        "attachment_count": attachment_count,
        "suspicious_attachment_count": suspicious_attachment_count,
        "attachment_risk_score": attachment_risk_score,
        "risk_score": score,
        "risk_level": risk_level
    }