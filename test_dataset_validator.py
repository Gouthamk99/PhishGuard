
import copy
import unittest

from evaluation.dataset_validator import (
    load_dataset,
    normalize_text,
    validate_attachment,
    validate_sample,
    validate_dataset
)


class TestDatasetValidator(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.dataset = load_dataset()

    def setUp(self):
        self.sample = copy.deepcopy(self.dataset[0])

    def test_valid_dataset(self):
        self.assertEqual(
            validate_dataset(self.dataset), []
        )

    def test_valid_sample(self):
        self.assertEqual(
            validate_sample(self.sample), []
        )

    def test_invalid_dataset_type(self):
        self.assertTrue(validate_dataset({}))

    def test_invalid_sample_type(self):
        self.assertTrue(validate_sample("invalid"))

    def test_missing_required_field(self):
        del self.sample["email_text"]
        self.assertTrue(validate_sample(self.sample))

    def test_unexpected_field(self):
        self.sample["unknown"] = "value"
        self.assertTrue(validate_sample(self.sample))

    def test_invalid_field_type(self):
        self.sample["email_text"] = 123
        self.assertTrue(validate_sample(self.sample))

    def test_empty_email_text(self):
        self.sample["email_text"] = "   "
        self.assertTrue(validate_sample(self.sample))

    def test_invalid_label(self):
        self.sample["label"] = "unknown"
        self.assertTrue(validate_sample(self.sample))

    def test_invalid_category(self):
        self.sample["category"] = "unknown"
        self.assertTrue(validate_sample(self.sample))

    def test_category_label_mismatch(self):
        self.sample["category"] = "personal_communication"
        self.assertTrue(validate_sample(self.sample))

    def test_invalid_difficulty(self):
        self.sample["difficulty"] = "extreme"
        self.assertTrue(validate_sample(self.sample))

    def test_invalid_id(self):
        self.sample["id"] = "INVALID"
        self.assertTrue(validate_sample(self.sample))

    def test_id_label_mismatch(self):
        self.sample["id"] = "LG001"
        self.assertTrue(validate_sample(self.sample))

    def test_oversized_email(self):
        self.sample["email_text"] = "A" * 20001
        self.assertTrue(validate_sample(self.sample))

    def test_invalid_attachment_list(self):
        self.sample["attachments"] = {}
        self.assertTrue(validate_sample(self.sample))

    def test_valid_attachment(self):
        attachment = {
            "filename": "document.pdf",
            "content_type": "application/pdf"
        }

        self.assertEqual(
            validate_attachment(attachment), []
        )

    def test_invalid_attachment_filename(self):
        attachment = {
            "filename": "",
            "content_type": "application/pdf"
        }

        self.assertTrue(
            validate_attachment(attachment)
        )

    def test_invalid_attachment_mime_type(self):
        attachment = {
            "filename": "document.pdf",
            "content_type": "invalid"
        }

        self.assertTrue(
            validate_attachment(attachment)
        )

    def test_unexpected_attachment_field(self):
        attachment = {
            "filename": "document.pdf",
            "content_type": "application/pdf",
            "binary": "unexpected"
        }

        self.assertTrue(
            validate_attachment(attachment)
        )

    def test_missing_attachment_metadata(self):
        self.sample["category"] = "suspicious_attachment"
        self.sample["attachments"] = []

        self.assertTrue(validate_sample(self.sample))

    def test_too_many_attachments(self):
        self.sample["attachments"] = [
            {
                "filename": "document.pdf",
                "content_type": "application/pdf"
            }
            for _ in range(26)
        ]

        self.assertTrue(validate_sample(self.sample))

    def test_duplicate_ids(self):
        dataset = copy.deepcopy(self.dataset)

        dataset[1]["id"] = dataset[0]["id"]

        errors = validate_dataset(dataset)

        self.assertTrue(
            any("Duplicate sample ID" in e for e in errors)
        )

    def test_duplicate_email_content(self):
        dataset = copy.deepcopy(self.dataset)

        dataset[1]["email_text"] = dataset[0]["email_text"]

        errors = validate_dataset(dataset)

        self.assertTrue(
            any("Duplicate email content" in e for e in errors)
        )

    def test_normalized_duplicate_content(self):
        dataset = copy.deepcopy(self.dataset)

        dataset[1]["email_text"] = (
            "  " + dataset[0]["email_text"].upper() + "  "
        )

        errors = validate_dataset(dataset)

        self.assertTrue(
            any("Duplicate email content" in e for e in errors)
        )

    def test_incorrect_dataset_distribution(self):
        dataset = self.dataset[:-1]

        self.assertTrue(validate_dataset(dataset))

    def test_text_normalization(self):
        self.assertEqual(
            normalize_text("  HELLO \n World  "),
            "hello world"
        )


if __name__ == "__main__":
    unittest.main()
