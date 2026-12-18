import os
import secrets

from flask import Flask, render_template, request, send_file

from itsdangerous import (
    URLSafeTimedSerializer,
    BadSignature,
    SignatureExpired
)

from analyzer import analyze_email
from training import load_training_emails, evaluate_answers
from report_generator import generate_pdf_report
app = Flask(__name__)

# Security Configuration

app.config["MAX_CONTENT_LENGTH"] = 256 * 1024

MAX_EMAIL_LENGTH = 20000

app.config["SECRET_KEY"] = (
    os.environ.get("PHISHGUARD_SECRET_KEY")
    or secrets.token_hex(32)
)

report_serializer = URLSafeTimedSerializer(
    app.config["SECRET_KEY"],
    salt="phishguard-pdf-report"
)

REPORT_TOKEN_MAX_AGE = 600

# Dashboard Route

@app.route("/")
def home():
    return render_template("index.html")


# Training Route

@app.route("/training", methods=["GET", "POST"])
def training():

    emails = load_training_emails()

    if request.method == "POST":

        answers = request.form.to_dict()

        try:
            result = evaluate_answers(emails, answers)

        except ValueError:
            return "Invalid or missing answers.", 400

        return render_template(
            "training_result.html",
            result=result
        )

    return render_template(
        "training.html",
        emails=emails
    )


# Email Analysis Route

@app.route("/analyze", methods=["GET", "POST"])
def analyze():

    if request.method == "POST":

        email_text = request.form.get("email_text", "")
        email_text = email_text.strip()

        # Validate empty input

        if not email_text:
            return render_template(
                "analyze.html",
                error="Email content cannot be empty."
            ), 400

        # Validate email length

        if len(email_text) > MAX_EMAIL_LENGTH:
            return render_template(
                "analyze.html",
                error="Email exceeds the maximum allowed length."
            ), 400

        # Analyze email

        result = analyze_email(email_text)

        # Generate signed report token

        
        # Include only information required by the PDF report.
        report_data = {
            "urgency": result["urgency"],
            "credentials": result["credentials"],
            "urls": result["urls"],
            "suspicious_urls": result["suspicious_urls"],
                        "url_findings": [
                item["findings"]
                for item in result["url_analysis"]
                if item["is_suspicious"]
            ],
            "risk_score": result["risk_score"],
            "risk_level": result["risk_level"],
            "reply_to_mismatch": result["reply_to_mismatch"],
            "sender_domain_flags": result["sender_domain_flags"],
            "impersonation_flags": result["impersonation_flags"],
            "sender_available": bool(result["sender"]),
            "reply_to_available": bool(result["reply_to"])
        }

        report_token = report_serializer.dumps(report_data)


        # Generate response

        response = app.make_response(
            render_template(
                "result.html",
                result=result,
                report_token=report_token
            )
        )

        # Prevent sensitive response caching

        response.headers["Cache-Control"] = "no-store"

        return response

    return render_template("analyze.html")


# PDF Download Route

@app.route("/download-report", methods=["POST"])
def download_report():

    # Retrieve signed report token

    report_token = request.form.get("report_token", "")

    # Validate missing token

    if not report_token:
        return "Report token is missing.", 400

    # Verify token signature and expiration

    try:

        result = report_serializer.loads(
            report_token,
            max_age=REPORT_TOKEN_MAX_AGE
        )

    except SignatureExpired:

        return (
            "Report has expired. Please analyze the email again.",
            400
        )

    except BadSignature:

        return "Invalid or modified report token.", 400

    # Generate PDF report

    try:

        pdf_buffer = generate_pdf_report(result)

    except Exception:

        app.logger.error("PDF report generation failed.")

        return "Unable to generate PDF report.", 500

    # Send PDF as downloadable attachment

    response = send_file(
        pdf_buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name="PhishGuard_Analysis_Report.pdf"
    )

    # Security headers

    response.headers["Cache-Control"] = "no-store"

    response.headers["X-Content-Type-Options"] = "nosniff"

    return response

@app.errorhandler(413)
def request_too_large(error):

    return "Request exceeds the maximum allowed size.", 413


# Start Flask Server

if __name__ == "__main__":
    app.run(debug=True)
