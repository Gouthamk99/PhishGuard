import json
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

DATA_FILE = BASE_DIR / "data" / "training_emails.json"

def load_training_emails():

    with open(DATA_FILE, "r", encoding="utf-8") as file:

        emails = json.load(file)

    return emails
def evaluate_answers(emails, answers):

    score = 0
    results = []

    for email in emails:

        answer_key = f"answer_{email['id']}"

        user_answer = answers.get(answer_key)

        if user_answer not in ("phishing", "legitimate"):
            raise ValueError("Missing or invalid answer")

        correct_answer = (
            "phishing" if email["is_phishing"]
            else "legitimate"
        )

        is_correct = user_answer == correct_answer

        if is_correct:
            score += 1

        results.append({
            "id": email["id"],
            "subject": email["subject"],
            "user_answer": user_answer,
            "correct_answer": correct_answer,
            "is_correct": is_correct,
            "explanation": email["explanation"]
        })

    return {
        "score": score,
        "total": len(emails),
        "results": results
    }