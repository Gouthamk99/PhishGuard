
import json
import re
import unicodedata

from collections import Counter
from pathlib import Path


DATASET_PATH = (
    Path(__file__).resolve().parent
    / "datasets"
    / "email_dataset.json"
)

REQUIRED_FIELDS = {
    "id",
    "label",
    "category",
    "difficulty",
    "email_text",
    "attachments",
    "description"
}

VALID_LABELS = {
    "phishing",
    "legitimate"
}

VALID_DIFFICULTIES = {
    "easy",
    "medium",
    "hard"
}

VALID_CATEGORIES = {
    "phishing": {
        "credential_harvesting",
        "urgency_social_engineering",
        "suspicious_url",
        "sender_impersonation",
        "suspicious_attachment"
    },
    "legitimate": {
        "personal_communication",
        "workplace_communication",
        "account_notification",
        "transactional_email",
        "legitimate_attachment"
    }
}

ATTACHMENT_CATEGORIES = {
    "suspicious_attachment",
    "legitimate_attachment"
}


def load_dataset(path=DATASET_PATH):
    """Load the evaluation dataset."""

    with open(path, "r", encoding="utf-8") as file:
        return json.load(file)


def normalize_text(text):
    """Normalize text for duplicate detection."""

    text = unicodedata.normalize("NFKC", text)
    text = text.casefold()

    return " ".join(text.split())


def validate_attachment(attachment):
    """Validate synthetic attachment metadata."""

    errors = []

    if not isinstance(attachment, dict):
        return ["Attachment must be a dictionary."]

    expected_fields = {
        "filename",
        "content_type"
    }

    if set(attachment) != expected_fields:
        errors.append(
            "Attachment must contain only filename "
            "and content_type."
        )

    filename = attachment.get("filename")
    content_type = attachment.get("content_type")

    if not isinstance(filename, str) or not filename.strip():
        errors.append("Invalid attachment filename.")

    if (
        not isinstance(content_type, str)
        or not re.fullmatch(
            r"[A-Za-z0-9!#$&^_.+-]+/"
            r"[A-Za-z0-9!#$&^_.+-]+",
            content_type
        )
    ):
        errors.append("Invalid attachment MIME type.")

    return errors


def validate_sample(sample):
    """Validate an individual email sample."""

    errors = []

    if not isinstance(sample, dict):
        return ["Sample must be a dictionary."]

    missing = REQUIRED_FIELDS - set(sample)
    unexpected = set(sample) - REQUIRED_FIELDS

    if missing:
        errors.append(
            f"Missing fields: {sorted(missing)}"
        )

    if unexpected:
        errors.append(
            f"Unexpected fields: {sorted(unexpected)}"
        )

    if missing:
        return errors

    string_fields = REQUIRED_FIELDS - {"attachments"}

    for field in sorted(string_fields):

        value = sample[field]

        if not isinstance(value, str) or not value.strip():
            errors.append(
                f"{field} must be a non-empty string."
            )

    if errors:
        return errors

    sample_id = sample["id"]
    label = sample["label"]
    category = sample["category"]
    difficulty = sample["difficulty"]

    if label not in VALID_LABELS:
        errors.append("Invalid label.")

    else:

        prefix = "PH" if label == "phishing" else "LG"

        if not re.fullmatch(
            rf"{prefix}[0-9]{{3}}",
            sample_id
        ):
            errors.append(
                "Sample ID does not match its label."
            )

        if category not in VALID_CATEGORIES[label]:
            errors.append(
                "Category does not match its label."
            )

    if difficulty not in VALID_DIFFICULTIES:
        errors.append("Invalid difficulty.")

    if len(sample["email_text"]) > 20000:
        errors.append(
            "Email text exceeds the application limit."
        )

    attachments = sample["attachments"]

    if not isinstance(attachments, list):
        errors.append("Attachments must be a list.")

    else:

        if len(attachments) > 25:
            errors.append("Too many attachments.")

        if category in ATTACHMENT_CATEGORIES:

            if not attachments:
                errors.append(
                    "Attachment category requires metadata."
                )

        for index, attachment in enumerate(
            attachments, start=1
        ):

            for error in validate_attachment(attachment):

                errors.append(
                    f"Attachment {index}: {error}"
                )

    return errors


def validate_dataset(dataset, expected_per_category=10):
    """Validate dataset structure and distribution."""

    errors = []

    if not isinstance(dataset, list):
        return ["Dataset must be a list."]

    seen_ids = set()
    seen_content = {}

    category_counts = Counter()
    label_counts = Counter()

    for index, sample in enumerate(dataset, start=1):

        sample_errors = validate_sample(sample)

        if sample_errors:

            for error in sample_errors:
                errors.append(
                    f"Sample {index}: {error}"
                )

            continue

        sample_id = sample["id"]
        label = sample["label"]
        category = sample["category"]

        if sample_id in seen_ids:
            errors.append(
                f"Duplicate sample ID: {sample_id}"
            )

        seen_ids.add(sample_id)

        normalized_content = normalize_text(
            sample["email_text"]
        )

        if normalized_content in seen_content:

            previous_id = seen_content[
                normalized_content
            ]

            errors.append(
                f"Duplicate email content: "
                f"{previous_id} and {sample_id}"
            )

        else:

            seen_content[normalized_content] = sample_id

        category_counts[(label, category)] += 1
        label_counts[label] += 1

    if expected_per_category is not None:

        for label, categories in VALID_CATEGORIES.items():

            for category in sorted(categories):

                actual = category_counts[
                    (label, category)
                ]

                if actual != expected_per_category:

                    errors.append(
                        f"{label}/{category}: "
                        f"expected {expected_per_category}, "
                        f"found {actual}."
                    )

        expected_total = (
            sum(
                len(categories)
                for categories in VALID_CATEGORIES.values()
            )
            * expected_per_category
        )

        if len(dataset) != expected_total:
            errors.append(
                f"Expected {expected_total} samples, "
                f"found {len(dataset)}."
            )

        for label, categories in VALID_CATEGORIES.items():

            expected_count = (
                len(categories) * expected_per_category
            )

            if label_counts[label] != expected_count:
                errors.append(
                    f"Incorrect label count for {label}."
                )

    return errors


def main():

    try:
        dataset = load_dataset()

    except (OSError, json.JSONDecodeError) as error:

        print(f"Dataset loading failed: {error}")
        return 1

    errors = validate_dataset(dataset)

    if errors:

        print("DATASET VALIDATION FAILED")

        for error in errors:
            print(f"- {error}")

        print(f"\nTotal errors: {len(errors)}")

        return 1

    print("DATASET VALIDATION PASSED")
    print(f"Total samples: {len(dataset)}")

    print(
        "Labels:",
        dict(Counter(
            sample["label"]
            for sample in dataset
        ))
    )

    print(
        "Unique IDs:",
        len({
            sample["id"]
            for sample in dataset
        })
    )

    print(
        "Attachment samples:",
        sum(
            bool(sample["attachments"])
            for sample in dataset
        )
    )

    print("Required fields: PASS")
    print("Data types: PASS")
    print("Label validation: PASS")
    print("Category validation: PASS")
    print("Difficulty validation: PASS")
    print("Duplicate IDs: None")
    print("Normalized duplicate emails: None")
    print("Attachment metadata: PASS")
    print("Category distribution: PASS")
    print("Total errors: 0")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
