
import re
import ipaddress
from urllib.parse import urlparse


def extract_urls(email_text):

    url_pattern = r"https?://[^\s<>\"']*"

    urls = re.findall(
        url_pattern,
        email_text,
        re.IGNORECASE
    )

    return urls

def inspect_urls(urls):
    suspicious_urls=[]

    shorteners=[
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "ow.ly",
        "cutt.ly"
    ]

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

    for url in urls:

        try:
            parsed = urlparse(url)

            if not parsed.hostname:
                raise ValueError("Missing hostname")

            port = parsed.port

        except ValueError:
            if url not in suspicious_urls:
                suspicious_urls.append(url)

            continue

        if len(url)>100:
            if url not in suspicious_urls:
                suspicious_urls.append(url)

        if parsed.scheme == "http":
            if url not in suspicious_urls:
                suspicious_urls.append(url)

        try:
            ipaddress.ip_address(parsed.hostname)

            if url not in suspicious_urls:
                suspicious_urls.append(url)

        except ValueError:
            pass

        #url
        if parsed.hostname in shorteners:
            if url not in suspicious_urls:
                suspicious_urls.append(url)

        #sus key det
        for keyword in suspicious_keywords:
            if keyword in url.lower():
                if url not in suspicious_urls:
                    suspicious_urls.append(url)
                break
            
    return suspicious_urls   

def calculate_risk_score(urgency,credentials,suspicious_urls):
    score=0
    score+=len(urgency)*10
    score+=len(credentials)*15
    score+=len(suspicious_urls)*20

    return min(score,100)    
 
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

def analyze_email(email_text):
    cleaned_text = process_email(email_text)

    urgency = detect_urgency(cleaned_text)

    credentials = detect_credentials(cleaned_text)

    urls = extract_urls(email_text)

    suspicious_urls = inspect_urls(urls)

    score = calculate_risk_score(
        urgency,
        credentials,
        suspicious_urls
    )

    risk_level = classify_risk(score)

    return {
        "urgency": urgency,
        "credentials": credentials,
        "urls": urls,
        "suspicious_urls": suspicious_urls,
        "risk_score": score,
        "risk_level": risk_level
    }