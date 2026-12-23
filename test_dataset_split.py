
import copy
import unittest

from collections import Counter

from evaluation.dataset_validator import (
    load_dataset,
    validate_dataset,
    normalize_text
)

from evaluation.split_dataset import (
    split_dataset,
    SEED,
    RELATED_GROUPS
)


class TestDatasetSplit(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.dataset = load_dataset()

        cls.development, cls.holdout = split_dataset(
            cls.dataset
        )

    def test_development_size(self):
        self.assertEqual(len(self.development), 70)

    def test_holdout_size(self):
        self.assertEqual(len(self.holdout), 30)

    def test_development_label_balance(self):

        counts = Counter(
            sample["label"]
            for sample in self.development
        )

        self.assertEqual(counts["phishing"], 35)
        self.assertEqual(counts["legitimate"], 35)

    def test_holdout_label_balance(self):

        counts = Counter(
            sample["label"]
            for sample in self.holdout
        )

        self.assertEqual(counts["phishing"], 15)
        self.assertEqual(counts["legitimate"], 15)

    def test_development_category_balance(self):

        counts = Counter(
            sample["category"]
            for sample in self.development
        )

        self.assertEqual(len(counts), 10)

        self.assertTrue(
            all(count == 7 for count in counts.values())
        )

    def test_holdout_category_balance(self):

        counts = Counter(
            sample["category"]
            for sample in self.holdout
        )

        self.assertEqual(len(counts), 10)

        self.assertTrue(
            all(count == 3 for count in counts.values())
        )

    def test_no_id_overlap(self):

        development_ids = {
            sample["id"]
            for sample in self.development
        }

        holdout_ids = {
            sample["id"]
            for sample in self.holdout
        }

        self.assertFalse(
            development_ids & holdout_ids
        )

    def test_no_missing_records(self):

        original_ids = {
            sample["id"]
            for sample in self.dataset
        }

        partition_ids = {
            sample["id"]
            for sample in self.development + self.holdout
        }

        self.assertEqual(original_ids, partition_ids)

    def test_no_content_overlap(self):

        development_text = {
            normalize_text(sample["email_text"])
            for sample in self.development
        }

        holdout_text = {
            normalize_text(sample["email_text"])
            for sample in self.holdout
        }

        self.assertFalse(
            development_text & holdout_text
        )

    def test_reproducible_split(self):

        first = split_dataset(self.dataset, seed=SEED)
        second = split_dataset(self.dataset, seed=SEED)

        self.assertEqual(first, second)

    def test_input_order_independence(self):

        reversed_dataset = list(
            reversed(self.dataset)
        )

        first = split_dataset(self.dataset)
        second = split_dataset(reversed_dataset)

        self.assertEqual(first, second)

    def test_original_dataset_unchanged(self):

        dataset = copy.deepcopy(self.dataset)
        original = copy.deepcopy(dataset)

        split_dataset(dataset)

        self.assertEqual(dataset, original)

    def test_related_groups_kept_in_development(self):

        development_ids = {
            sample["id"]
            for sample in self.development
        }

        for group in RELATED_GROUPS:

            with self.subTest(group=group):

                self.assertTrue(
                    set(group).issubset(development_ids)
                )

    def test_development_validation(self):

        self.assertEqual(
            validate_dataset(
                self.development,
                expected_per_category=7
            ),
            []
        )

    def test_holdout_validation(self):

        self.assertEqual(
            validate_dataset(
                self.holdout,
                expected_per_category=3
            ),
            []
        )

    def test_invalid_dataset_rejected(self):

        with self.assertRaises(ValueError):
            split_dataset([])

    def test_record_integrity(self):

        original = {
            sample["id"]: sample
            for sample in self.dataset
        }

        reconstructed = {
            sample["id"]: sample
            for sample in self.development + self.holdout
        }

        self.assertEqual(original, reconstructed)


if __name__ == "__main__":
    unittest.main()
