
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from copy import deepcopy

from evaluation.evaluation_engine import (
    EvaluationError,
    DEVELOPMENT_PATH,
    validate_threshold,
    predict_label,
    classify_prediction,
    prepare_attachments,
    evaluate_sample,
    evaluate_dataset,
    summarize_results,
    save_results
)

from evaluation.dataset_validator import load_dataset


class TestEvaluationEngine(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.dataset = load_dataset(DEVELOPMENT_PATH)

    def test_valid_thresholds(self):
        for threshold in [0, 30, 60, 100]:
            validate_threshold(threshold)

    def test_invalid_threshold_range(self):
        for threshold in [-1, 101]:
            with self.assertRaises(ValueError):
                validate_threshold(threshold)

    def test_invalid_threshold_type(self):
        for threshold in ["60", 60.5, None, True]:
            with self.assertRaises(ValueError):
                validate_threshold(threshold)

    def test_low_score_prediction(self):
        self.assertEqual(predict_label(0), "legitimate")

    def test_below_threshold(self):
        self.assertEqual(predict_label(59), "legitimate")

    def test_exact_threshold(self):
        self.assertEqual(predict_label(60), "phishing")

    def test_above_threshold(self):
        self.assertEqual(predict_label(61), "phishing")

    def test_maximum_score(self):
        self.assertEqual(predict_label(100), "phishing")

    def test_custom_threshold(self):
        self.assertEqual(
            predict_label(30, threshold=30),
            "phishing"
        )

    def test_invalid_risk_score(self):
        for score in [-1, 101, "60", None, True]:
            with self.assertRaises(ValueError):
                predict_label(score)

    def test_true_positive(self):
        self.assertEqual(
            classify_prediction("phishing", "phishing"),
            "TP"
        )

    def test_true_negative(self):
        self.assertEqual(
            classify_prediction("legitimate", "legitimate"),
            "TN"
        )

    def test_false_positive(self):
        self.assertEqual(
            classify_prediction("legitimate", "phishing"),
            "FP"
        )

    def test_false_negative(self):
        self.assertEqual(
            classify_prediction("phishing", "legitimate"),
            "FN"
        )

    def test_invalid_actual_label(self):
        with self.assertRaises(ValueError):
            classify_prediction("unknown", "phishing")

    def test_invalid_predicted_label(self):
        with self.assertRaises(ValueError):
            classify_prediction("phishing", "unknown")

    def test_empty_attachments(self):
        self.assertEqual(prepare_attachments([]), [])

    def test_attachment_analysis(self):
        attachments = prepare_attachments([
            {
                "filename": "invoice.pdf.exe",
                "content_type": "application/octet-stream"
            }
        ])

        self.assertEqual(len(attachments), 1)
        self.assertEqual(attachments[0]["risk_score"], 90)

    def test_single_sample_evaluation(self):
        sample = self.dataset[0]
        result = evaluate_sample(sample)

        self.assertEqual(result["id"], sample["id"])
        self.assertEqual(
            result["actual_label"],
            sample["label"]
        )
        self.assertIn(
            result["predicted_label"],
            ["phishing", "legitimate"]
        )
        self.assertTrue(0 <= result["risk_score"] <= 100)

    def test_prediction_record_consistency(self):
        result = evaluate_sample(self.dataset[0])

        self.assertEqual(
            result["correct"],
            result["actual_label"] == result["predicted_label"]
        )

        self.assertEqual(
            result["outcome"],
            classify_prediction(
                result["actual_label"],
                result["predicted_label"]
            )
        )

    def test_sample_not_modified(self):
        sample = deepcopy(self.dataset[0])
        original = deepcopy(sample)

        evaluate_sample(sample)

        self.assertEqual(sample, original)

    def test_no_raw_email_in_prediction(self):
        result = evaluate_sample(self.dataset[0])

        self.assertNotIn("email_text", result)
        self.assertNotIn("attachments", result)

    @patch("evaluation.evaluation_engine.analyze_email")
    def test_analyzer_failure(self, mock_analyzer):
        mock_analyzer.side_effect = RuntimeError(
            "Simulated analyzer failure"
        )

        with self.assertRaises(EvaluationError):
            evaluate_sample(self.dataset[0])

    @patch("evaluation.evaluation_engine.analyze_email")
    def test_invalid_analyzer_output(self, mock_analyzer):
        mock_analyzer.return_value = {"risk_score": 150}

        with self.assertRaises(EvaluationError):
            evaluate_sample(self.dataset[0])

    def test_invalid_dataset(self):
        with self.assertRaises(EvaluationError):
            evaluate_dataset([])

    @patch("evaluation.evaluation_engine.evaluate_sample")
    def test_dataset_evaluation_count(self, mock_evaluate):
        mock_evaluate.side_effect = lambda sample, threshold: {
            "id": sample["id"]
        }

        results = evaluate_dataset(self.dataset)

        self.assertEqual(len(results), 70)
        self.assertEqual(mock_evaluate.call_count, 70)

        self.assertEqual(
            {result["id"] for result in results},
            {sample["id"] for sample in self.dataset}
        )

    @patch("evaluation.evaluation_engine.evaluate_sample")
    def test_dataset_aborts_on_error(self, mock_evaluate):
        mock_evaluate.side_effect = EvaluationError(
            "Simulated evaluation failure"
        )

        with self.assertRaises(EvaluationError):
            evaluate_dataset(self.dataset)

        self.assertEqual(mock_evaluate.call_count, 1)

    def test_summary_counts(self):
        results = [
            {"outcome": "TP"},
            {"outcome": "TP"},
            {"outcome": "TN"},
            {"outcome": "FP"},
            {"outcome": "FN"}
        ]

        summary = summarize_results(results)

        self.assertEqual(summary["total_samples"], 5)
        self.assertEqual(summary["correct_predictions"], 3)
        self.assertEqual(summary["incorrect_predictions"], 2)
        self.assertEqual(summary["true_positives"], 2)
        self.assertEqual(summary["true_negatives"], 1)
        self.assertEqual(summary["false_positives"], 1)
        self.assertEqual(summary["false_negatives"], 1)

    def test_empty_summary(self):
        summary = summarize_results([])

        self.assertTrue(
            all(value == 0 for value in summary.values())
        )

    def test_save_results(self):
        results = [evaluate_sample(self.dataset[0])]

        with TemporaryDirectory() as directory:
            path = Path(directory) / "results.json"

            save_results(results, path, threshold=60)

            self.assertTrue(path.exists())

            with path.open("r", encoding="utf-8") as file:
                report = json.load(file)

            self.assertEqual(report["dataset"], "development")
            self.assertEqual(report["threshold"], 60)
            self.assertEqual(report["predictions"], results)
            self.assertEqual(
                report["summary"]["total_samples"], 1
            )

            self.assertFalse(path.with_suffix(".tmp").exists())


if __name__ == "__main__":
    unittest.main()
