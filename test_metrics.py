
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from evaluation.metrics import (
    safe_divide,
    calculate_metrics,
    calculate_metrics_from_results,
    save_metrics
)


class TestMetrics(unittest.TestCase):

    def setUp(self):
        self.baseline = calculate_metrics(3, 35, 0, 32)

    def test_safe_division(self):
        self.assertEqual(safe_divide(5, 10), 0.5)

    def test_zero_division(self):
        self.assertEqual(safe_divide(5, 0), 0.0)

    def test_total_samples(self):
        self.assertEqual(self.baseline["total_samples"], 70)

    def test_confusion_matrix_counts(self):
        self.assertEqual(self.baseline["true_positives"], 3)
        self.assertEqual(self.baseline["true_negatives"], 35)
        self.assertEqual(self.baseline["false_positives"], 0)
        self.assertEqual(self.baseline["false_negatives"], 32)

    def test_accuracy(self):
        self.assertAlmostEqual(
            self.baseline["accuracy"], 38 / 70
        )

    def test_precision(self):
        self.assertEqual(self.baseline["precision"], 1.0)

    def test_recall(self):
        self.assertAlmostEqual(
            self.baseline["recall"], 3 / 35
        )

    def test_f1_score(self):
        self.assertAlmostEqual(
            self.baseline["f1_score"], 6 / 38
        )

    def test_specificity(self):
        self.assertEqual(self.baseline["specificity"], 1.0)

    def test_false_positive_rate(self):
        self.assertEqual(
            self.baseline["false_positive_rate"], 0.0
        )

    def test_false_negative_rate(self):
        self.assertAlmostEqual(
            self.baseline["false_negative_rate"], 32 / 35
        )

    def test_error_rate(self):
        self.assertAlmostEqual(
            self.baseline["error_rate"], 32 / 70
        )

    def test_balanced_accuracy(self):
        self.assertAlmostEqual(
            self.baseline["balanced_accuracy"], 38 / 70
        )

    def test_perfect_classifier(self):
        metrics = calculate_metrics(35, 35, 0, 0)

        for key in [
            "accuracy", "precision", "recall",
            "f1_score", "specificity", "balanced_accuracy"
        ]:
            self.assertEqual(metrics[key], 1.0)

        for key in [
            "false_positive_rate",
            "false_negative_rate",
            "error_rate"
        ]:
            self.assertEqual(metrics[key], 0.0)

    def test_completely_incorrect_classifier(self):
        metrics = calculate_metrics(0, 0, 35, 35)

        self.assertEqual(metrics["accuracy"], 0.0)
        self.assertEqual(metrics["f1_score"], 0.0)
        self.assertEqual(metrics["false_positive_rate"], 1.0)
        self.assertEqual(metrics["false_negative_rate"], 1.0)
        self.assertEqual(metrics["error_rate"], 1.0)

    def test_empty_dataset(self):
        metrics = calculate_metrics(0, 0, 0, 0)

        self.assertTrue(
            all(value == 0 for value in metrics.values())
        )

    def test_no_predicted_positives(self):
        metrics = calculate_metrics(0, 35, 0, 35)

        self.assertEqual(metrics["precision"], 0.0)
        self.assertEqual(metrics["recall"], 0.0)
        self.assertEqual(metrics["f1_score"], 0.0)
        self.assertEqual(metrics["accuracy"], 0.5)

    def test_no_actual_positives(self):
        metrics = calculate_metrics(0, 30, 5, 0)

        self.assertEqual(metrics["recall"], 0.0)
        self.assertEqual(metrics["false_negative_rate"], 0.0)

    def test_no_actual_negatives(self):
        metrics = calculate_metrics(30, 0, 0, 5)

        self.assertEqual(metrics["specificity"], 0.0)
        self.assertEqual(metrics["false_positive_rate"], 0.0)

    def test_negative_counts(self):
        for index in range(4):
            counts = [1, 1, 1, 1]
            counts[index] = -1

            with self.assertRaises(ValueError):
                calculate_metrics(*counts)

    def test_invalid_count_types(self):
        for value in ["3", 3.5, None, True]:
            with self.assertRaises(ValueError):
                calculate_metrics(value, 35, 0, 32)

    def test_metrics_from_results(self):
        results = (
            [{"outcome": "TP"}] * 3
            + [{"outcome": "TN"}] * 35
            + [{"outcome": "FN"}] * 32
        )

        self.assertEqual(
            calculate_metrics_from_results(results),
            self.baseline
        )

    def test_invalid_prediction_outcome(self):
        with self.assertRaises(ValueError):
            calculate_metrics_from_results([
                {"outcome": "UNKNOWN"}
            ])

    def test_empty_prediction_results(self):
        self.assertEqual(
            calculate_metrics_from_results([]),
            calculate_metrics(0, 0, 0, 0)
        )

    def test_metric_complements(self):
        self.assertAlmostEqual(
            self.baseline["accuracy"]
            + self.baseline["error_rate"],
            1.0
        )

        self.assertAlmostEqual(
            self.baseline["recall"]
            + self.baseline["false_negative_rate"],
            1.0
        )

        self.assertAlmostEqual(
            self.baseline["specificity"]
            + self.baseline["false_positive_rate"],
            1.0
        )

    def test_save_metrics(self):
        with TemporaryDirectory() as directory:

            path = Path(directory) / "baseline_metrics.json"

            save_metrics(self.baseline, path, threshold=60)

            self.assertTrue(path.exists())

            with path.open("r", encoding="utf-8") as file:
                report = json.load(file)

            self.assertEqual(report["dataset"], "development")
            self.assertEqual(report["evaluation"], "baseline")
            self.assertEqual(report["threshold"], 60)
            self.assertEqual(report["metric_scale"], "0 to 1")
            self.assertEqual(report["zero_division"], 0)
            self.assertEqual(report["metrics"], self.baseline)

            self.assertFalse(
                path.with_suffix(".tmp").exists()
            )


if __name__ == "__main__":
    unittest.main()
