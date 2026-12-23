
import json
import unittest
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory

from evaluation.evaluation_engine import (
    predict_label,
    classify_prediction
)

from evaluation.threshold_optimizer import (
    reclassify_predictions,
    evaluate_threshold,
    evaluate_all_thresholds,
    rank_thresholds,
    select_best_threshold,
    compare_metrics,
    build_optimization_report,
    save_optimization_report
)


def make_prediction(sample_id, actual, score):

    predicted = predict_label(score, 60)

    return {
        "id": sample_id,
        "actual_label": actual,
        "predicted_label": predicted,
        "risk_score": score,
        "threshold": 60,
        "correct": actual == predicted,
        "outcome": classify_prediction(
            actual, predicted
        )
    }


class TestThresholdOptimizer(unittest.TestCase):

    def setUp(self):

        self.results = [
            make_prediction("PH001", "phishing", 70),
            make_prediction("PH002", "phishing", 35),
            make_prediction("PH003", "phishing", 15),
            make_prediction("PH004", "phishing", 0),
            make_prediction("LG001", "legitimate", 0),
            make_prediction("LG002", "legitimate", 10),
            make_prediction("LG003", "legitimate", 0),
            make_prediction("LG004", "legitimate", 5)
        ]

    def test_reclassification_count(self):
        results = reclassify_predictions(
            self.results, 15
        )
        self.assertEqual(len(results), 8)

    def test_reclassification_threshold(self):
        results = reclassify_predictions(
            self.results, 15
        )
        self.assertTrue(
            all(r["threshold"] == 15 for r in results)
        )

    def test_exact_threshold_boundary(self):
        results = reclassify_predictions(
            self.results, 15
        )
        self.assertEqual(
            results[2]["predicted_label"], "phishing"
        )

    def test_below_threshold(self):
        results = reclassify_predictions(
            self.results, 15
        )
        self.assertEqual(
            results[5]["predicted_label"], "legitimate"
        )

    def test_updated_outcome(self):
        results = reclassify_predictions(
            self.results, 15
        )
        self.assertEqual(results[1]["outcome"], "TP")
        self.assertTrue(results[1]["correct"])

    def test_false_positive_reclassification(self):
        results = reclassify_predictions(
            self.results, 10
        )
        self.assertEqual(results[5]["outcome"], "FP")
        self.assertFalse(results[5]["correct"])

    def test_original_predictions_unchanged(self):
        original = deepcopy(self.results)

        reclassify_predictions(self.results, 15)

        self.assertEqual(self.results, original)

    def test_risk_scores_preserved(self):
        updated = reclassify_predictions(
            self.results, 15
        )

        self.assertEqual(
            [r["risk_score"] for r in updated],
            [r["risk_score"] for r in self.results]
        )

    def test_invalid_threshold_range(self):
        for threshold in [-1, 101]:
            with self.assertRaises(ValueError):
                reclassify_predictions(
                    self.results, threshold
                )

    def test_invalid_threshold_type(self):
        for threshold in ["15", 15.5, True, None]:
            with self.assertRaises(ValueError):
                reclassify_predictions(
                    self.results, threshold
                )

    def test_baseline_metrics(self):
        metrics = evaluate_threshold(
            self.results, 60
        )["metrics"]

        self.assertEqual(metrics["true_positives"], 1)
        self.assertEqual(metrics["false_negatives"], 3)
        self.assertEqual(metrics["true_negatives"], 4)
        self.assertEqual(metrics["false_positives"], 0)

    def test_optimized_metrics(self):
        metrics = evaluate_threshold(
            self.results, 15
        )["metrics"]

        self.assertEqual(metrics["true_positives"], 3)
        self.assertEqual(metrics["false_negatives"], 1)
        self.assertEqual(metrics["true_negatives"], 4)
        self.assertEqual(metrics["false_positives"], 0)
        self.assertEqual(metrics["accuracy"], 0.875)

    def test_zero_threshold(self):
        metrics = evaluate_threshold(
            self.results, 0
        )["metrics"]

        self.assertEqual(metrics["true_positives"], 4)
        self.assertEqual(metrics["false_positives"], 4)
        self.assertEqual(metrics["recall"], 1.0)

    def test_maximum_threshold(self):
        metrics = evaluate_threshold(
            self.results, 100
        )["metrics"]

        self.assertEqual(metrics["true_positives"], 0)
        self.assertEqual(metrics["false_negatives"], 4)
        self.assertEqual(metrics["true_negatives"], 4)

    def test_all_thresholds_count(self):
        results = evaluate_all_thresholds(self.results)

        self.assertEqual(len(results), 101)

    def test_complete_threshold_coverage(self):
        results = evaluate_all_thresholds(self.results)

        self.assertEqual(
            [r["threshold"] for r in results],
            list(range(101))
        )

    def test_empty_dataset_rejected(self):
        with self.assertRaises(ValueError):
            evaluate_all_thresholds([])

    def test_invalid_baseline_rejected(self):
        self.results[0]["outcome"] = "FN"

        with self.assertRaises(ValueError):
            evaluate_all_thresholds(self.results)

    def test_threshold_ranking(self):
        results = evaluate_all_thresholds(self.results)
        ranked = rank_thresholds(results)

        scores = [
            r["metrics"]["f1_score"]
            for r in ranked
        ]

        self.assertEqual(
            scores,
            sorted(scores, reverse=True)
        )

    def test_best_threshold(self):
        results = evaluate_all_thresholds(self.results)
        best = select_best_threshold(results)

        self.assertEqual(best["threshold"], 15)

    def test_higher_threshold_tie_breaker(self):
        results = [
            evaluate_threshold(self.results, 11),
            evaluate_threshold(self.results, 15)
        ]

        best = select_best_threshold(results)

        self.assertEqual(best["threshold"], 15)

    def test_empty_threshold_selection(self):
        with self.assertRaises(ValueError):
            select_best_threshold([])

    def test_metric_comparison(self):
        baseline = evaluate_threshold(self.results, 60)
        optimized = evaluate_threshold(self.results, 15)

        comparison = compare_metrics(
            baseline, optimized
        )

        self.assertAlmostEqual(
            comparison["accuracy"]["difference"],
            0.25
        )

        self.assertAlmostEqual(
            comparison["recall"]["difference"],
            0.5
        )

    def test_optimization_report(self):
        report = build_optimization_report(self.results)

        self.assertEqual(report["dataset"], "development")
        self.assertEqual(report["total_samples"], 8)
        self.assertEqual(report["thresholds_evaluated"], 101)
        self.assertEqual(report["baseline"]["threshold"], 60)
        self.assertEqual(report["optimized"]["threshold"], 15)

    def test_top_ten_thresholds(self):
        report = build_optimization_report(self.results)

        self.assertEqual(
            len(report["top_10_thresholds"]), 10
        )

        self.assertEqual(
            report["top_10_thresholds"][0],
            report["optimized"]
        )

    def test_save_optimization_report(self):
        report = build_optimization_report(self.results)

        with TemporaryDirectory() as directory:

            path = (
                Path(directory)
                / "threshold_optimization.json"
            )

            save_optimization_report(report, path)

            self.assertTrue(path.exists())

            with path.open("r", encoding="utf-8") as file:
                saved = json.load(file)

            self.assertEqual(
                saved["optimized"]["threshold"], 15
            )

            self.assertEqual(
                saved["thresholds_evaluated"], 101
            )

            self.assertFalse(
                path.with_suffix(".tmp").exists()
            )


if __name__ == "__main__":
    unittest.main()
