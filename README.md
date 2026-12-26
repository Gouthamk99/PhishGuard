# MailVeyrix

> Formerly known as PhishGuard. Historical benchmark artifacts retain the original project name to preserve evaluation integrity.

### Phishing Email Detection & Security Awareness Tool

![Python](https://img.shields.io/badge/Python-3.11-blue)
![Flask](https://img.shields.io/badge/Flask-Web%20Framework-black)
![Tests](https://img.shields.io/badge/Tests-411%20Passed-brightgreen)
![Domain](https://img.shields.io/badge/Domain-Cybersecurity-red)
![Version](https://img.shields.io/badge/Benchmark-v1.0-blue)

## Overview

MailVeyrix is a Python-based cybersecurity portfolio project designed to identify potential phishing indicators in suspicious emails and improve user awareness through interactive training.

The application uses rule-based detection techniques to analyze email content, URLs, sender information and attachment metadata. It generates explainable risk assessments and downloadable PDF reports.

The project demonstrates practical knowledge of email security, secure application development, threat detection, automated testing and reproducible security evaluation.

## Key Features

| Feature | Description |
|---|---|
| Email Analysis | Detects suspicious patterns in email content |
| URL Analysis | Identifies potentially malicious URL characteristics |
| Sender Analysis | Detects suspicious sender domains and Reply-To mismatches |
| Brand Impersonation | Identifies potential trusted-brand lookalike domains |
| Attachment Analysis | Evaluates suspicious extensions, filenames and MIME inconsistencies |
| EML File Upload | Supports analysis of uploaded email files |
| HTML Email Parsing | Extracts visible text and URLs from HTML emails |
| Risk Scoring | Generates a risk score between 0 and 100 |
| Awareness Training | Provides interactive phishing identification exercises |
| PDF Reports | Generates downloadable security assessment reports |
| Benchmark Evaluation | Evaluates detection performance using a synthetic dataset |

## Application Screenshots

### Dashboard

![Dashboard](docs/screenshots/dashboard.png)

### Email Analysis

![Email Analysis](docs/screenshots/email-analysis.png)

### Phishing Analysis Result

![Analysis Result](docs/screenshots/analysis-result.png)

### EML File Upload

![EML Upload](docs/screenshots/eml-upload.png)

### Security Awareness Training

![Training](docs/screenshots/training.png)

### Training Results

![Training Results](docs/screenshots/training-result.png)

## System Architecture

```mermaid
flowchart TD
    A[User] --> B[Flask Web Application]
    B --> C[Email Text Input]
    B --> D[EML File Upload]
    B --> E[Awareness Training]
    D --> F[EML Parser]
    F --> G[HTML Email Parser]
    C --> H[Detection Engine]
    F --> H
    G --> H
    H --> I[Content Analysis]
    H --> J[URL Analysis]
    H --> K[Sender Analysis]
    H --> L[Attachment Analysis]
    I --> M[Risk Scoring]
    J --> M
    K --> M
    L --> M
    M --> N[Analysis Results]
    N --> O[Signed Report Token]
    O --> P[PDF Report Generator]
    E --> Q[Training Evaluation]
    Q --> R[Training Results]
```

## Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python 3.11 |
| Backend | Flask |
| Frontend | HTML, CSS, Jinja2 |
| Email Processing | Python Email Library, HTMLParser |
| Report Generation | ReportLab |
| Token Security | ItsDangerous |
| Testing | Python unittest, Flask Test Client |
| Static Security Analysis | Bandit |
| Dependency Auditing | pip-audit |
| Version Control | Git, GitHub |
| Development Environment | Visual Studio Code |

## Installation

### Prerequisites

- Python 3.11
- Git
- pip

### Clone the Repository

```bash
git clone https://github.com/Gouthamk99/MailVeyrix.git
cd MailVeyrix
```

### Create a Virtual Environment

```bash
python -m venv venv
```

Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

Linux or macOS:

```bash
source venv/bin/activate
```

### Install Dependencies

```bash
python -m pip install --upgrade pip setuptools
python -m pip install -r requirements.txt
```

### Run the Application

```bash
python app.py
```

Open the following address in your browser:

http://127.0.0.1:5000

The application runs locally with Flask debug mode disabled.

## Detection Methodology

MailVeyrix uses a heuristic detection engine that evaluates multiple phishing indicators.

### Email Content Analysis

- Urgency and pressure-based language
- Credential-related requests
- Suspicious account verification messages

### URL Analysis

- Insecure HTTP links
- IP-based URLs
- URL shortening services
- Suspicious keywords
- Unusually long URLs
- Nonstandard ports
- Suspicious encoding
- Potential brand impersonation

### Sender Analysis

- From and Reply-To domain mismatches
- Suspicious sender domain characteristics
- Punycode domains
- Potential trusted-brand impersonation

### Attachment Analysis

- Executable file extensions
- Macro-enabled documents
- Archive files
- Suspicious double extensions
- MIME type inconsistencies
- Suspicious filename characteristics

### Risk Classification

| Risk Score | Classification |
|---|---|
| 0–29 | Low Risk |
| 30–59 | Medium Risk |
| 60–100 | High Risk |

Risk scores represent heuristic indicators, not statistically calibrated probabilities of phishing.

## Benchmark Evaluation

A synthetic dataset was created to evaluate the detection engine and investigate the effectiveness of classification threshold optimization.

### Dataset Composition

| Dataset | Samples |
|---|---:|
| Total emails | 100 |
| Phishing emails | 50 |
| Legitimate emails | 50 |
| Development samples | 70 |
| Holdout samples | 30 |
| Email categories | 10 |
| Thresholds evaluated | 101 |

The classification threshold was optimized using the development dataset before evaluation against the reserved holdout dataset.

### Holdout Evaluation Results

| Metric | Baseline | Optimized |
|---|---:|---:|
| Classification threshold | 60 | 15 |
| Accuracy | 63.33% | 63.33% |
| Precision | 100.00% | 66.67% |
| Recall | 26.67% | 53.33% |
| F1 Score | 42.11% | 59.26% |
| False Negative Rate | 73.33% | 46.67% |
| False Positive Rate | 0.00% | 26.67% |

### Evaluation Findings

- Recall improved by 26.67 percentage points.
- F1 score improved by 17.15 percentage points.
- False negative rate decreased by 26.66 percentage points using rounded values.
- Overall accuracy remained unchanged.
- Improved phishing detection came at the cost of additional false positives and reduced precision.

The evaluation demonstrates the trade-off between detecting more phishing emails and incorrectly flagging legitimate messages.

The optimized threshold is an experimental benchmark result. It does not replace the application's existing risk classification thresholds.

The proposed benchmark performance targets were not achieved.

Detailed results are available in [Evaluation Summary](evaluation/reports/evaluation_summary.md).

## Security Controls

MailVeyrix implements several defensive programming practices:

- Input validation and request size restrictions
- Email file size and MIME processing limits
- Attachment metadata analysis without executing attachments
- Local analysis without fetching suspicious URLs
- Signed and time-limited PDF report tokens
- Report token tampering and expiration validation
- Response security headers
- HTML and PDF content escaping
- Environment-based secret key configuration
- Disabled Flask debug mode
- Localhost-only development server

These controls reduce selected application risks but do not constitute production-grade security assurance.

## Automated Testing

The project includes 411 automated tests covering:

- Email content analysis
- URL detection
- Sender impersonation detection
- EML parsing
- HTML parsing
- Attachment risk analysis
- File upload validation
- PDF generation
- Report token security
- Awareness training
- Dataset validation
- Evaluation metrics
- Threshold optimization
- Benchmark integrity

Run the automated test suite:

```bash
python -m unittest discover -q
```

Latest verified result:

```text
Ran 411 tests

OK
```

Six additional integration checks also reported successful results.

### Benchmark Integrity Verification

```bash
python -c "from evaluation.final_evaluation import verify_evaluation_reports; verify_evaluation_reports(); print('BENCHMARK INTEGRITY: PASS')"
```

Expected output:

```text
BENCHMARK INTEGRITY: PASS
```

## Security Assessment

Static application analysis was performed using Bandit, and installed dependencies were assessed using pip-audit.

The final targeted Bandit scan of `app.py` reported zero findings after disabling Flask debug mode.

Previously reported setuptools advisories were no longer reported after upgrading the local packaging environment.

One Pillow advisory remained unresolved in the dependency audit:

- Package: Pillow 13.0.0
- Advisory: CVE-2026-137940
- Fixed version: Not reported by the scanner at the time of assessment

These findings are point-in-time scanner results and do not guarantee the absence of vulnerabilities.

## Project Structure

```text
MailVeyrix/
├── app.py
├── analyzer.py
├── attachment_analyzer.py
├── eml_parser.py
├── html_email_parser.py
├── report_generator.py
├── training.py
├── requirements.txt
├── README.md
├── data/
│   └── training_emails.json
├── docs/
│   └── screenshots/
├── evaluation/
│   ├── datasets/
│   ├── reports/
│   ├── build_dataset.py
│   ├── dataset_validator.py
│   ├── evaluation_engine.py
│   ├── error_analysis.py
│   ├── metrics.py
│   ├── split_dataset.py
│   ├── threshold_optimizer.py
│   ├── holdout_evaluator.py
│   ├── final_evaluation.py
│   └── selected_threshold.json
├── static/
│   ├── dashboard.css
│   └── style.css
├── templates/
└── test_*.py
```

## Known Limitations

- Detection relies on predefined rules rather than machine learning.
- The benchmark uses a small synthetic dataset with limited diversity.
- The reserved holdout dataset was not completely blind to prior development.
- Benchmark results should not be interpreted as real-world detection accuracy.
- The application does not verify SPF, DKIM or DMARC authentication.
- Attachment analysis is metadata-based and does not perform malware sandboxing.
- URLs are not checked against live threat intelligence services.
- Signed report tokens provide integrity, not confidentiality.
- A dependency advisory remains unresolved.
- Temporary file resource warnings were observed during testing.
- The application has not undergone comprehensive production security testing.

## Future Enhancements

- Real-world phishing dataset evaluation
- Improved detection rules and feature engineering
- Email authentication verification
- Threat intelligence integration
- Machine learning-assisted classification
- Improved attachment inspection
- Expanded security awareness exercises

## Educational Disclaimer

MailVeyrix is an educational cybersecurity portfolio project. It is not intended to replace enterprise email security gateways, antivirus software or professional malware analysis platforms.

Do not rely solely on its risk score when determining whether an email is safe.

## Author

**L Goutham Krishna**

B.Tech – Computer Science and Engineering

Cybersecurity Enthusiast | Python Developer

GitHub: [Gouthamk99](https://github.com/Gouthamk99)

---

Developed to demonstrate practical cybersecurity, secure software development, email threat analysis and security testing skills.