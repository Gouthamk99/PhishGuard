
import json
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from evaluation.error_analysis import (
    validate_predictions,
    extract_errors,
    analyze_by_group,
    score_statistics,
    analyze_score_distribution,
    analyze_indicators,
    build_error_analysis,
    save_error_analysis
)


def make_prediction(sample_id, actual, score,
                    category, difficulty,
                    indicators=None):

    predicted = (
        "phishing" if score >= 60
        else "legitimate"
    )

    outcomes = {
        ("phishing", "phishing"): "TP",
        ("legitimate", "legitimate"): "TN",
        ("legitimate", "phishing"): "FP",
        ("phishing", "legitimate"): "FN"
    }

    return {
        "id": sample_id,
        "actual_label": actual,
        "predicted_label": predicted,
        "risk_score": score,
        "threshold": 60,
        "correct": actual == predicted,
        "outcome": outcomes[(actual, predicted)],
        "category": category,
        "difficulty": difficulty,
        "indicators": indicators or {}
    }


class TestErrorAnalysis(unittest.TestCase):

    def setUp(self):

        self.results = [
            make_prediction(
                "PH001", "phishing", 70,
                "credential_harvesting", "easy",
                {"credential_count": 2}
            ),
            make_prediction(
                "PH002", "phishing", 20,
                "credential_harvesting", "medium",
                {"suspicious_url_count": 1}
            ),
            make_prediction(
                "PH003", "phishing", 0,
                "sender_impersonation", "hard"
            ),
            make_prediction(
                "LG001", "legitimate", 0,
                "personal_communication", "easy"
            ),
            make_prediction(
                "LG002", "legitimate", 65,
                "workplace_communication", "hard",
                {"urgency_count": 2}
            )
        ]

    def test_valid_predictions(self):
        validate_predictions(self.results)

    def test_invalid_predictions_type(self):
        with self.assertRaises(ValueError):
            validate_predictions({})

    def test_duplicate_ids(self):
        results = self.results + [self.results[0]]

        with self.assertRaises(ValueError):
            validate_predictions(results)

    def test_inconsistent_threshold(self):
        self.results[0]["threshold"] = 30

        with self.assertRaises(ValueError):
            validate_predictions(self.results)

    def test_inconsistent_predicted_label(self):
        self.results[0]["predicted_label"] = "legitimate"

        with self.assertRaises(ValueError):
            validate_predictions(self.results)

    def test_inconsistent_outcome(self):
        self.results[0]["outcome"] = "FN"

        with self.assertRaises(ValueError):
            validate_predictions(self.results)

    def test_inconsistent_correctness(self):
        self.results[0]["correct"] = False

        with self.assertRaises(ValueError):
            validate_predictions(self.results)

    def test_invalid_risk_score(self):
        self.results[0]["risk_score"] = 101

        with self.assertRaises(ValueError):
            validate_predictions(self.results)

    def test_extract_false_negatives(self):
        errors = extract_errors(self.results)

        self.assertEqual(
            len(errors["false_negatives"]), 2
        )

    def test_extract_false_positives(self):
        errors = extract_errors(self.results)

        self.assertEqual(
            len(errors["false_positives"]), 1
        )

    def test_extract_correct_ids(self):
        errors = extract_errors(self.results)

        self.assertEqual(
            {r["id"] for r in errors["false_negatives"]},
            {"PH002", "PH003"}
        )

        self.assertEqual(
            errors["false_positives"][0]["id"],
            "LG002"
        )

    def test_empty_errors(self):
        self.assertEqual(
            extract_errors([]),
            {"false_positives": [], "false_negatives": []}
        )

    def test_category_analysis(self):
        groups = analyze_by_group(
            self.results, "category"
        )

        metrics = groups["credential_harvesting"]

        self.assertEqual(metrics["total_samples"], 2)
        self.assertEqual(metrics["accuracy"], 0.5)
        self.assertEqual(metrics["recall"], 0.5)

    def test_difficulty_analysis(self):
        groups = analyze_by_group(
            self.results, "difficulty"
        )

        self.assertEqual(
            groups["easy"]["accuracy"], 1.0
        )

        self.assertEqual(
            groups["hard"]["accuracy"], 0.0
        )

    def test_group_counts(self):
        groups = analyze_by_group(
            self.results, "category"
        )

        self.assertEqual(
            sum(m["total_samples"] for m in groups.values()),
            len(self.results)
        )

    def test_score_statistics(self):
        stats = score_statistics([0, 20, 70])

        self.assertEqual(stats["count"], 3)
        self.assertEqual(stats["minimum"], 0)
        self.assertEqual(stats["maximum"], 70)
        self.assertEqual(stats["mean"], 30)
        self.assertEqual(stats["median"], 20)

    def test_empty_score_statistics(self):
        stats = score_statistics([])

        self.assertEqual(stats["count"], 0)

        for key in ["minimum", "maximum", "mean", "median"]:
            self.assertIsNone(stats[key])

    def test_score_distribution(self):
        distribution = analyze_score_distribution(
            self.results
        )

        self.assertEqual(
            distribution["phishing"]["statistics"]["count"],
            3
        )

        self.assertEqual(
            distribution["legitimate"]["statistics"]["count"],
            2
        )

    def test_risk_band_boundaries(self):
        results = [
            make_prediction(
                f"PH{i:03d}", "phishing", score,
                "suspicious_url", "easy"
            )
            for i, score in enumerate(
                [0, 29, 30, 59, 60, 100], start=1
            )
        ]

        distribution = analyze_score_distribution(results)

        self.assertEqual(
            distribution["phishing"]["risk_bands"],
            {"low": 2, "medium": 2, "high": 2}
        )

    def test_score_frequencies(self):
        distribution = analyze_score_distribution(
            self.results
        )

        self.assertEqual(
            distribution["phishing"]["frequencies"],
            {0: 1, 20: 1, 70: 1}
        )

    def test_indicator_presence(self):
        indicators = analyze_indicators(self.results)

        self.assertEqual(
            indicators["indicator_presence"],
            {
                "credential_count": 1,
                "suspicious_url_count": 1,
                "urgency_count": 1
            }
        )

    def test_zero_indicator_samples(self):
        indicators = analyze_indicators(self.results)

        self.assertEqual(
            indicators["zero_indicator_count"], 2
        )

        self.assertEqual(
            set(indicators["zero_indicator_samples"]),
            {"PH003", "LG001"}
        )

    def test_zero_value_indicators(self):
        self.results[2]["indicators"] = {
            "urgency_count": 0,
            "reply_to_mismatch": False
        }

        indicators = analyze_indicators(
            [self.results[2]]
        )

        self.assertEqual(
            indicators["zero_indicator_count"], 1
        )

    def test_empty_indicator_analysis(self):
        indicators = analyze_indicators([])

        self.assertEqual(indicators["total_samples"], 0)
        self.assertEqual(indicators["indicator_presence"], {})
        self.assertEqual(indicators["zero_indicator_count"], 0)

    def test_complete_error_report(self):
        report = build_error_analysis(self.results)

        self.assertEqual(report["dataset"], "development")
        self.assertEqual(report["threshold"], 60)
        self.assertEqual(report["false_negative_count"], 2)
        self.assertEqual(report["false_positive_count"], 1)

        self.assertAlmostEqual(
            report["overall_metrics"]["accuracy"], 0.4
        )

    def test_input_not_modified(self):
        original = deepcopy(self.results)

        build_error_analysis(self.results)

        self.assertEqual(self.results, original)

    def test_save_error_report(self):
        report = build_error_analysis(self.results)

        with TemporaryDirectory() as directory:

            path = Path(directory) / "error_analysis.json"

            save_error_analysis(report, path)

            self.assertTrue(path.exists())

            with path.open("r", encoding="utf-8") as file:
                saved = json.load(file)

            self.assertEqual(
                saved["false_negative_count"], 2
            )

            self.assertEqual(
                saved["false_positive_count"], 1
            )

            self.assertFalse(
                path.with_suffix(".tmp").exists()
            )


if __name__ == "__main__":
    unittest.main()
