
import unittest

from evaluation.final_evaluation import (
    require,
    verify_prediction_membership,
    verify_metrics,
    assess_targets,
    build_summary,
    verify_evaluation_reports
)

from evaluation.metrics import calculate_metrics


class TestFinalEvaluation(unittest.TestCase):

    def test_require_pass(self):
        require(True, "Unexpected failure")

    def test_require_failure(self):
        with self.assertRaises(ValueError):
            require(False, "Expected failure")

    def test_membership_pass(self):

        dataset = [{
            "id": "PH901",
            "label": "phishing",
            "category": "credential_harvesting",
            "difficulty": "easy"
        }]

        predictions = [{
            "id": "PH901",
            "actual_label": "phishing",
            "category": "credential_harvesting",
            "difficulty": "easy"
        }]

        verify_prediction_membership(
            predictions, dataset
        )

    def test_membership_mismatch(self):

        dataset = [{
            "id": "PH901",
            "label": "phishing",
            "category": "credential_harvesting",
            "difficulty": "easy"
        }]

        predictions = [{
            "id": "PH902",
            "actual_label": "phishing",
            "category": "credential_harvesting",
            "difficulty": "easy"
        }]

        with self.assertRaises(ValueError):
            verify_prediction_membership(
                predictions, dataset
            )

    def test_membership_count_mismatch(self):

        with self.assertRaises(ValueError):
            verify_prediction_membership(
                [],
                [{
                    "id": "PH901",
                    "label": "phishing",
                    "category": "credential_harvesting",
                    "difficulty": "easy"
                }]
            )

    def test_metric_verification(self):

        predictions = [{
            "id": "PH901",
            "actual_label": "phishing",
            "predicted_label": "phishing",
            "risk_score": 70,
            "threshold": 60,
            "correct": True,
            "outcome": "TP"
        }]

        expected = calculate_metrics(1, 0, 0, 0)

        self.assertEqual(
            verify_metrics(predictions, expected, 60),
            expected
        )

    def test_metric_mismatch_rejected(self):

        with self.assertRaises(ValueError):
            verify_metrics(
                [],
                {"accuracy": 1.0},
                60
            )

    def test_all_targets_met(self):

        metrics = calculate_metrics(15, 15, 0, 0)

        results = assess_targets(metrics)

        self.assertTrue(
            all(r["passed"] for r in results.values())
        )

    def test_holdout_targets_not_met(self):

        metrics = calculate_metrics(8, 11, 4, 7)

        results = assess_targets(metrics)

        self.assertFalse(
            any(r["passed"] for r in results.values())
        )

    def test_target_boundary(self):

        metrics = {
            "accuracy": 0.85,
            "precision": 0.85,
            "recall": 0.90,
            "f1_score": 0.85,
            "false_negative_rate": 0.10
        }

        results = assess_targets(metrics)

        self.assertTrue(
            all(r["passed"] for r in results.values())
        )

    def test_summary_generation(self):

        results = {
            "development_baseline":
                calculate_metrics(3, 35, 0, 32),
            "development_optimized":
                calculate_metrics(22, 33, 2, 13),
            "holdout_baseline":
                calculate_metrics(4, 15, 0, 11),
            "holdout_optimized":
                calculate_metrics(8, 11, 4, 7),
            "selected_threshold": 15,
            "thresholds_evaluated": 101,
            "ph001_in_holdout": True
        }

        summary = build_summary(results)

        self.assertIn("Evaluation Report v1.0", summary)
        self.assertIn("63.33%", summary)
        self.assertIn("59.26%", summary)
        self.assertIn("Targets achieved: 0/5", summary)
        self.assertIn("PH001", summary)
        self.assertIn("not fully blind", summary)

    def test_frozen_report_consistency(self):

        # Read existing reports only.
        # No new holdout predictions are generated.

        results = verify_evaluation_reports()

        self.assertEqual(
            results["selected_threshold"], 15
        )

        self.assertEqual(
            results["thresholds_evaluated"], 101
        )

        self.assertAlmostEqual(
            results["holdout_optimized"]["accuracy"],
            19 / 30
        )


if __name__ == "__main__":
    unittest.main()
