
import json
import hashlib
import unittest

from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from evaluation.evaluation_engine import (
    predict_label,
    classify_prediction
)

from evaluation.holdout_evaluator import (
    calculate_file_hash,
    verify_frozen_files,
    load_frozen_configuration,
    validate_holdout_dataset,
    evaluate_holdout,
    save_holdout_report,
    main
)


MODULE = "evaluation.holdout_evaluator"


def make_prediction(sample, threshold):

    actual = sample["label"]
    score = sample["score"]

    predicted = predict_label(
        score, threshold
    )

    return {
        "id": sample["id"],
        "actual_label": actual,
        "predicted_label": predicted,
        "risk_score": score,
        "threshold": threshold,
        "correct": actual == predicted,
        "outcome": classify_prediction(
            actual, predicted
        )
    }


class TestHoldoutEvaluator(unittest.TestCase):

    def setUp(self):

        self.config = {
            "baseline_threshold": 60,
            "selected_threshold": 15
        }

        self.dataset = [
            {
                "id": "PH901",
                "label": "phishing",
                "score": 70
            },
            {
                "id": "PH902",
                "label": "phishing",
                "score": 20
            },
            {
                "id": "LG901",
                "label": "legitimate",
                "score": 0
            },
            {
                "id": "LG902",
                "label": "legitimate",
                "score": 15
            }
        ]

    def build_mock_report(self):

        with patch(
            MODULE + ".validate_holdout_dataset"
        ), patch(
            MODULE + ".evaluate_sample",
            side_effect=make_prediction
        ) as evaluator:

            report = evaluate_holdout(
                self.dataset,
                self.config
            )

            return report, evaluator.call_count

    def test_file_hash(self):

        with TemporaryDirectory() as directory:

            path = Path(directory) / "sample.txt"
            content = b"PhishGuard integrity test"

            path.write_bytes(content)

            expected = hashlib.sha256(
                content
            ).hexdigest().upper()

            self.assertEqual(
                calculate_file_hash(path),
                expected
            )

    def test_missing_hash_file(self):

        with TemporaryDirectory() as directory:

            path = Path(directory) / "missing.txt"

            with self.assertRaises(FileNotFoundError):
                calculate_file_hash(path)

    def test_frozen_integrity_pass(self):

        with TemporaryDirectory() as directory:

            root = Path(directory)
            path = root / "sample.txt"
            path.write_bytes(b"original")

            expected = calculate_file_hash(path)

            with patch(
                MODULE + ".PROJECT_DIR", root
            ), patch(
                MODULE + ".EXPECTED_HASHES",
                {"sample.txt": expected}
            ):

                verified = verify_frozen_files()

                self.assertEqual(
                    verified["sample.txt"],
                    expected
                )

    def test_frozen_integrity_failure(self):

        with TemporaryDirectory() as directory:

            root = Path(directory)
            path = root / "sample.txt"
            path.write_bytes(b"modified")

            with patch(
                MODULE + ".PROJECT_DIR", root
            ), patch(
                MODULE + ".EXPECTED_HASHES",
                {"sample.txt": "INVALID_HASH"}
            ):

                with self.assertRaises(ValueError):
                    verify_frozen_files()

    def test_frozen_configuration(self):

        with TemporaryDirectory() as directory:

            root = Path(directory)

            config_path = root / "config.json"
            optimization_path = root / "optimization.json"

            config = {
                "status": "frozen",
                "selection_dataset": "development",
                "baseline_threshold": 60,
                "selected_threshold": 15
            }

            config_path.write_text(
                json.dumps(config),
                encoding="utf-8"
            )

            optimization_path.write_text(
                json.dumps({
                    "optimized": {"threshold": 15}
                }),
                encoding="utf-8"
            )

            with patch(
                MODULE + ".CONFIG_PATH", config_path
            ), patch(
                MODULE + ".OPTIMIZATION_PATH",
                optimization_path
            ):

                self.assertEqual(
                    load_frozen_configuration(),
                    config
                )

    def test_unfrozen_configuration_rejected(self):

        with TemporaryDirectory() as directory:

            path = Path(directory) / "config.json"

            path.write_text(
                json.dumps({"status": "draft"}),
                encoding="utf-8"
            )

            with patch(
                MODULE + ".CONFIG_PATH", path
            ):

                with self.assertRaises(ValueError):
                    load_frozen_configuration()

    def test_invalid_dataset_rejected(self):

        with patch(
            MODULE + ".validate_dataset",
            return_value=["Invalid dataset"]
        ):

            with self.assertRaises(ValueError):
                validate_holdout_dataset([])

    def test_incorrect_sample_count(self):

        with patch(
            MODULE + ".validate_dataset",
            return_value=[]
        ):

            with self.assertRaises(ValueError):
                validate_holdout_dataset([])

    def test_invalid_label_distribution(self):

        dataset = [
            {
                "id": f"PH{i:03d}",
                "label": "phishing"
            }
            for i in range(30)
        ]

        with patch(
            MODULE + ".validate_dataset",
            return_value=[]
        ):

            with self.assertRaises(ValueError):
                validate_holdout_dataset(dataset)

    def test_dataset_overlap_rejected(self):

        dataset = [
            {
                "id": f"PH{i:03d}",
                "label": "phishing"
            }
            for i in range(15)
        ] + [
            {
                "id": f"LG{i:03d}",
                "label": "legitimate"
            }
            for i in range(15)
        ]

        with patch(
            MODULE + ".validate_dataset",
            return_value=[]
        ), patch(
            MODULE + ".load_dataset",
            return_value=[{"id": "PH000"}]
        ):

            with self.assertRaises(ValueError):
                validate_holdout_dataset(dataset)

    def test_holdout_report_metadata(self):

        report, _ = self.build_mock_report()

        self.assertEqual(report["dataset"], "holdout")
        self.assertEqual(
            report["benchmark_type"], "synthetic"
        )
        self.assertEqual(report["total_samples"], 4)

        self.assertEqual(
            report["threshold_selection_dataset"],
            "development"
        )

    def test_each_sample_evaluated_once(self):

        _, calls = self.build_mock_report()

        self.assertEqual(calls, len(self.dataset))

    def test_baseline_confusion_matrix(self):

        report, _ = self.build_mock_report()

        metrics = report["baseline"]["metrics"]

        self.assertEqual(metrics["true_positives"], 1)
        self.assertEqual(metrics["true_negatives"], 2)
        self.assertEqual(metrics["false_positives"], 0)
        self.assertEqual(metrics["false_negatives"], 1)

    def test_optimized_confusion_matrix(self):

        report, _ = self.build_mock_report()

        metrics = report["optimized"]["metrics"]

        self.assertEqual(metrics["true_positives"], 2)
        self.assertEqual(metrics["true_negatives"], 1)
        self.assertEqual(metrics["false_positives"], 1)
        self.assertEqual(metrics["false_negatives"], 0)

    def test_risk_scores_preserved(self):

        report, _ = self.build_mock_report()

        baseline = report["baseline_predictions"]
        optimized = report["optimized_predictions"]

        self.assertEqual(
            [r["risk_score"] for r in baseline],
            [r["risk_score"] for r in optimized]
        )

    def test_thresholds_preserved(self):

        report, _ = self.build_mock_report()

        self.assertEqual(
            report["baseline"]["threshold"], 60
        )

        self.assertEqual(
            report["optimized"]["threshold"], 15
        )

    def test_input_not_modified(self):

        original = deepcopy(self.dataset)

        self.build_mock_report()

        self.assertEqual(self.dataset, original)

    def test_metric_comparison(self):

        report, _ = self.build_mock_report()

        comparison = report["comparison"]

        self.assertAlmostEqual(
            comparison["accuracy"]["difference"],
            0.0
        )

        self.assertAlmostEqual(
            comparison["recall"]["difference"],
            0.5
        )

    def test_save_holdout_report(self):

        report, _ = self.build_mock_report()

        with TemporaryDirectory() as directory:

            path = Path(directory) / "holdout.json"

            save_holdout_report(report, path)

            saved = json.loads(
                path.read_text(encoding="utf-8")
            )

            self.assertEqual(saved, report)

    def test_report_overwrite_blocked(self):

        with TemporaryDirectory() as directory:

            path = Path(directory) / "holdout.json"

            save_holdout_report(
                {"original": True}, path
            )

            with self.assertRaises(FileExistsError):

                save_holdout_report(
                    {"modified": True}, path
                )

            saved = json.loads(
                path.read_text(encoding="utf-8")
            )

            self.assertEqual(
                saved, {"original": True}
            )

    def test_repeated_evaluation_blocked(self):

        with TemporaryDirectory() as directory:

            path = Path(directory) / "holdout.json"
            path.write_text("{}", encoding="utf-8")

            with patch(
                MODULE + ".REPORT_PATH", path
            ), patch(
                MODULE + ".evaluate_holdout"
            ) as evaluator, patch("builtins.print"):

                self.assertEqual(main(), 1)

                evaluator.assert_not_called()


if __name__ == "__main__":
    unittest.main()
