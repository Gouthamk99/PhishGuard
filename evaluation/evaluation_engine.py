
import json
from pathlib import Path
from collections import Counter

from analyzer import analyze_email
from attachment_analyzer import analyze_attachment

from evaluation.dataset_validator import (
    load_dataset,
    validate_dataset
)


BASE_DIR = Path(__file__).resolve().parent

DEVELOPMENT_PATH = (
    BASE_DIR / "datasets" / "development.json"
)

REPORT_PATH = (
    BASE_DIR / "reports" / "development_results.json"
)

DEFAULT_THRESHOLD = 60

VALID_LABELS = {"phishing", "legitimate"}


class EvaluationError(Exception):
    """Raised when dataset evaluation fails."""
    pass


def validate_threshold(threshold):

    if type(threshold) is not int:
        raise ValueError("Threshold must be an integer.")

    if not 0 <= threshold <= 100:
        raise ValueError(
            "Threshold must be between 0 and 100."
        )


def predict_label(risk_score, threshold=DEFAULT_THRESHOLD):

    validate_threshold(threshold)

    if type(risk_score) is not int:
        raise ValueError("Risk score must be an integer.")

    if not 0 <= risk_score <= 100:
        raise ValueError(
            "Risk score must be between 0 and 100."
        )

    if risk_score >= threshold:
        return "phishing"

    return "legitimate"


def classify_prediction(actual, predicted):

    if actual not in VALID_LABELS:
        raise ValueError("Invalid actual label.")

    if predicted not in VALID_LABELS:
        raise ValueError("Invalid predicted label.")

    if actual == "phishing":

        if predicted == "phishing":
            return "TP"

        return "FN"

    if predicted == "phishing":
        return "FP"

    return "TN"


def prepare_attachments(attachments):

    return [
        analyze_attachment(
            attachment["filename"],
            attachment["content_type"]
        )
        for attachment in attachments
    ]


def evaluate_sample(sample, threshold=DEFAULT_THRESHOLD):

    validate_threshold(threshold)

    try:

        attachments = prepare_attachments(
            sample["attachments"]
        )

        analysis = analyze_email(
            sample["email_text"],
            attachments=attachments
        )

        risk_score = analysis["risk_score"]

        actual_label = sample["label"]

        predicted_label = predict_label(
            risk_score,
            threshold
        )

        outcome = classify_prediction(
            actual_label,
            predicted_label
        )

        return {
            "id": sample["id"],
            "category": sample["category"],
            "difficulty": sample["difficulty"],
            "actual_label": actual_label,
            "predicted_label": predicted_label,
            "risk_score": risk_score,
            "risk_level": analysis["risk_level"],
            "threshold": threshold,
            "correct": actual_label == predicted_label,
            "outcome": outcome,
            "attachment_count": analysis["attachment_count"],
            "attachment_risk_score": analysis[
                "attachment_risk_score"
            ],
            "indicators": {
                "urgency_count": len(analysis["urgency"]),
                "credential_count": len(
                    analysis["credentials"]
                ),
                "suspicious_url_count": len(
                    analysis["suspicious_urls"]
                ),
                "reply_to_mismatch": analysis[
                    "reply_to_mismatch"
                ],
                "sender_domain_flag_count": len(
                    analysis["sender_domain_flags"]
                ),
                "impersonation_flag_count": len(
                    analysis["impersonation_flags"]
                ),
                "suspicious_attachment_count": analysis[
                    "suspicious_attachment_count"
                ]
            }
        }

    except Exception as error:

        raise EvaluationError(
            f"Evaluation failed for sample "
            f"{sample.get('id', 'unknown')}: "
            f"{type(error).__name__}"
        ) from error


def evaluate_dataset(dataset, threshold=DEFAULT_THRESHOLD):

    validate_threshold(threshold)

    errors = validate_dataset(
        dataset,
        expected_per_category=7
    )

    if errors:

        raise EvaluationError(
            "Dataset validation failed: "
            + "; ".join(errors)
        )

    results = []

    for sample in dataset:

        result = evaluate_sample(
            sample,
            threshold
        )

        results.append(result)

    return results


def summarize_results(results):

    outcomes = Counter(
        result["outcome"]
        for result in results
    )

    return {
        "total_samples": len(results),
        "correct_predictions": (
            outcomes["TP"] + outcomes["TN"]
        ),
        "incorrect_predictions": (
            outcomes["FP"] + outcomes["FN"]
        ),
        "true_positives": outcomes["TP"],
        "true_negatives": outcomes["TN"],
        "false_positives": outcomes["FP"],
        "false_negatives": outcomes["FN"]
    }


def save_results(results, path=REPORT_PATH,
                 threshold=DEFAULT_THRESHOLD):

    path = Path(path)

    report = {
        "dataset": "development",
        "threshold": threshold,
        "summary": summarize_results(results),
        "predictions": results
    }

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    temporary_path = path.with_suffix(".tmp")

    try:

        with temporary_path.open(
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                report,
                file,
                indent=4,
                ensure_ascii=False
            )

        temporary_path.replace(path)

    finally:

        if temporary_path.exists():
            temporary_path.unlink()


def main():

    try:

        dataset = load_dataset(DEVELOPMENT_PATH)

        results = evaluate_dataset(
            dataset,
            DEFAULT_THRESHOLD
        )

        save_results(
            results,
            REPORT_PATH,
            DEFAULT_THRESHOLD
        )

        summary = summarize_results(results)

        print("DEVELOPMENT EVALUATION COMPLETED")
        print(f"Threshold: {DEFAULT_THRESHOLD}")

        for key, value in summary.items():
            print(f"{key}: {value}")

        print(f"Report saved: {REPORT_PATH}")

        return 0

    except (
        OSError,
        ValueError,
        EvaluationError
    ) as error:

        print(f"EVALUATION FAILED: {error}")

        return 1


if __name__ == "__main__":
    raise SystemExit(main())
