from io import BytesIO
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle
)


def build_attachment_report_lines(report_data):
    """Build attachment metadata report lines."""

    attachments = report_data.get(
        "attachment_details", []
    )

    lines = [
        f"Total attachments: "
        f"{report_data.get('attachment_count', 0)}",

        f"Flagged attachments: "
        f"{report_data.get('suspicious_attachment_count', 0)}",

        f"Attachment risk contribution: "
        f"{report_data.get('attachment_risk_score', 0)}/100"
    ]

    if not attachments:

        lines.append(
            "No attachment metadata available."
        )

    for index, attachment in enumerate(
        attachments, start=1
    ):

        lines.append(
            f"Attachment {index}"
        )

        lines.append(
            f"Extension: "
            f"{attachment.get('extension') or 'Unknown'}"
        )

        lines.append(
            f"Declared MIME type: "
            f"{attachment.get('content_type', 'Unknown')}"
        )

        lines.append(
            f"Risk score: "
            f"{attachment.get('risk_score', 0)}/100"
        )

        lines.append(
            f"Risk level: "
            f"{attachment.get('risk_level', 'Unknown')}"
        )

        findings = attachment.get("findings", [])

        if findings:

            for finding in findings:

                lines.append(
                    f"Indicator: {finding}"
                )

        else:

            lines.append(
                "No metadata risk indicators detected."
            )

    lines.append(
        "Attachment analysis is metadata-based only. "
        "File contents have not been scanned for malware."
    )

    return lines

def generate_pdf_report(result):

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        title="PhishGuard Analysis Report",
        author="PhishGuard"
    )

    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="ReportTitle",
            fontSize=24,
            leading=30,
            textColor=colors.HexColor("#0f172a"),
            spaceAfter=15
        )
    )

    elements = []

    elements.append(
        Paragraph("PhishGuard", styles["ReportTitle"])
    )

    elements.append(
        Paragraph(
            "Phishing Email Analysis Report",
            styles["Heading2"]
        )
    )

    generated_at = datetime.now().astimezone().strftime(
        "%d-%m-%Y %H:%M:%S %Z"
    )

    elements.append(
        Paragraph(
            f"Generated on: {generated_at}",
            styles["Normal"]
        )
    )

    elements.append(Spacer(1, 20))

    # Risk assessment

    elements.append(
        Paragraph(
            "1. Risk Assessment",
            styles["Heading2"]
        )
    )

    risk_score = result["risk_score"]
    risk_level = result["risk_level"]

    risk_colors = {
    "Low": colors.HexColor("#15803d"),
    "Medium": colors.HexColor("#b45309"),
    "High": colors.HexColor("#dc2626"),
    "Low Risk": colors.HexColor("#15803d"),
    "Medium Risk": colors.HexColor("#b45309"),
    "High Risk": colors.HexColor("#dc2626")
    }

    risk_color = risk_colors.get(
        risk_level, colors.black
    )

    risk_data = [
        ["Risk Score", "Risk Level"],
        [f"{risk_score}/100", risk_level]
    ]

    risk_table = Table(
        risk_data,
        colWidths=[220, 220]
    )

    risk_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0),
         colors.HexColor("#0f172a")),

        ("TEXTCOLOR", (0, 0), (-1, 0),
         colors.white),

        ("BACKGROUND", (0, 1), (-1, 1),
         colors.HexColor("#f1f5f9")),

        ("TEXTCOLOR", (0, 1), (-1, 1),
         risk_color),

        ("FONTNAME", (0, 0), (-1, -1),
         "Helvetica-Bold"),

        ("ALIGN", (0, 0), (-1, -1),
         "CENTER"),

        ("FONTSIZE", (0, 1), (-1, 1), 16),

        ("TOPPADDING", (0, 0), (-1, -1), 12),

        ("BOTTOMPADDING", (0, 0), (-1, -1), 12),

        ("GRID", (0, 0), (-1, -1),
         0.5, colors.lightgrey)
    ]))

    elements.append(risk_table)

    elements.append(Spacer(1, 20))

    # Threat detection summary

    elements.append(
        Paragraph(
            "2. Threat Detection Summary",
            styles["Heading2"]
        )
    )

    
    summary_data = [
        ["Detection Category", "Count"],
        ["Urgency Indicators", len(result["urgency"])],
        ["Credential Indicators", len(result["credentials"])],
        ["Total URLs", len(result["urls"])],
        ["Suspicious URLs", len(result["suspicious_urls"])],
        [
            "Reply-To Mismatch",
            int(result.get("reply_to_mismatch", False))
        ],
        [
            "Sender Domain Indicators",
            len(result.get("sender_domain_flags", []))
        ],
        [
            "Domain Impersonation Indicators",
            len(result.get("impersonation_flags", []))
        ]
    ]


    summary_table = Table(
        summary_data,
        colWidths=[320, 120]
    )

    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0),
         colors.HexColor("#0f172a")),

        ("TEXTCOLOR", (0, 0), (-1, 0),
         colors.white),

        ("FONTNAME", (0, 0), (-1, 0),
         "Helvetica-Bold"),

        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.white, colors.HexColor("#f1f5f9")]),

        ("GRID", (0, 0), (-1, -1),
         0.5, colors.lightgrey),

        ("ALIGN", (1, 1), (1, -1), "CENTER"),

        ("TOPPADDING", (0, 0), (-1, -1), 10),

        ("BOTTOMPADDING", (0, 0), (-1, -1), 10)
    ]))

    elements.append(summary_table)

    elements.append(Spacer(1, 20))

    # Detailed findings

    # Prepare detailed URL findings.
    url_details = []

    url_findings = result.get("url_findings", [])

    for index, url in enumerate(
        result["suspicious_urls"]
    ):

        url_details.append(
            f"URL {index + 1}: {url}"
        )

        if index < len(url_findings):

            for finding in url_findings[index]:

                url_details.append(
                    f"Indicator: {finding}"
                )

    sections = [
        ("3. Urgency Indicators", result["urgency"]),
        ("4. Credential Indicators", result["credentials"]),
        ("5. Suspicious URLs", url_details)
    ]


    for heading, findings in sections:

        elements.append(
            Paragraph(heading, styles["Heading2"])
        )

        if findings:

            for item in findings:

                safe_text = escape(str(item))

                elements.append(
                    Paragraph(
                        safe_text,
                        styles["Normal"]
                    )
                )

                elements.append(Spacer(1, 5))

        else:

            elements.append(
                Paragraph(
                    "No indicators detected.",
                    styles["Normal"]
                )
            )

        elements.append(Spacer(1, 15))


    # Advanced sender analysis

    elements.append(
        Paragraph(
            "6. Advanced Sender Analysis",
            styles["Heading2"]
        )
    )

    sender_findings = []

    if result.get("reply_to_mismatch"):

        sender_findings.append(
            "Sender and Reply-To domains do not match."
        )

    elif (
        result.get("sender_available")
        and result.get("reply_to_available")
    ):

        sender_findings.append(
            "No Reply-To domain mismatch detected."
        )

    else:

        sender_findings.append(
            "Insufficient valid header information "
            "to assess Reply-To mismatch."
        )

    sender_findings.extend(
        result.get("sender_domain_flags", [])
    )

    sender_findings.extend(
        result.get("impersonation_flags", [])
    )

    for finding in sender_findings:

        elements.append(
            Paragraph(
                escape(str(finding)),
                styles["Normal"]
            )
        )

        elements.append(Spacer(1, 5))

    elements.append(Spacer(1, 10))

    elements.append(
        Paragraph(
            "Sender analysis is heuristic and does not "
            "verify SPF, DKIM, DMARC or sender authenticity.",
            styles["Italic"]
        )
    )

    elements.append(Spacer(1, 15))


    # 7. Attachment analysis

    elements.append(
        Paragraph(
            "7. Attachment Analysis",
            styles["Heading2"]
        )
    )

    attachment_lines = build_attachment_report_lines(
        result
    )

    for line in attachment_lines:

        elements.append(
            Paragraph(
                escape(str(line)),
                styles["Normal"]
            )
        )

        elements.append(Spacer(1, 5))

    elements.append(Spacer(1, 15))

    # 8 Security recommendations

    elements.append(
        Paragraph(
            "8. Security Recommendations",
            styles["Heading2"]
        )
    )

    recommendations = [
        "Verify the sender through an independent channel.",
        "Avoid clicking suspicious or unknown links.",
        "Never share passwords or sensitive credentials.",
        "Report suspected phishing emails.",
        "Use multi-factor authentication."
    ]

    for recommendation in recommendations:

        elements.append(
            Paragraph(
                recommendation,
                styles["Normal"]
            )
        )

        elements.append(Spacer(1, 5))

    elements.append(Spacer(1, 20))

    elements.append(
        Paragraph(
            "Disclaimer: This automated assessment is "
            "based on detected indicators and does not "
            "guarantee that an email is safe or malicious.",
            styles["Italic"]
        )
    )

    document.build(elements)

    buffer.seek(0)

    return buffer
