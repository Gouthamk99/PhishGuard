
import json
from pathlib import Path

from evaluation.evaluation_engine import (
    summarize_results
)


BASE_DIR = Path(__file__).resolve().parent

RESULTS_PATH = (
    BASE_DIR / "reports" / "development_results.json"
)

METRICS_PATH = (
    BASE_DIR / "reports" / "baseline_metrics.json"
)


def safe_divide(numerator, denominator):

    if denominator == 0:
        return 0.0

    return numerator / denominator


def calculate_metrics(tp, tn, fp, fn):

    counts = [tp, tn, fp, fn]

    if any(type(value) is not int for value in counts):
        raise ValueError(
            "Confusion matrix counts must be integers."
        )

    if any(value < 0 for value in counts):
        raise ValueError(
            "Confusion matrix counts cannot be negative."
        )

    total = tp + tn + fp + fn

    accuracy = safe_divide(tp + tn, total)

    precision = safe_divide(tp, tp + fp)

    recall = safe_divide(tp, tp + fn)

    f1_score = safe_divide(
        2 * tp,
        2 * tp + fp + fn
    )

    specificity = safe_divide(tn, tn + fp)

    false_positive_rate = safe_divide(
        fp, fp + tn
    )

    false_negative_rate = safe_divide(
        fn, fn + tp
    )

    error_rate = safe_divide(
        fp + fn, total
    )

    balanced_accuracy = (
        recall + specificity
    ) / 2

    return {
        "total_samples": total,
        "true_positives": tp,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1_score": f1_score,
        "specificity": specificity,
        "false_positive_rate": false_positive_rate,
        "false_negative_rate": false_negative_rate,
        "error_rate": error_rate,
        "balanced_accuracy": balanced_accuracy
    }


def calculate_metrics_from_results(results):

    valid_outcomes = {"TP", "TN", "FP", "FN"}

    for result in results:

        if result.get("outcome") not in valid_outcomes:
            raise ValueError(
                "Invalid prediction outcome."
            )

    summary = summarize_results(results)

    return calculate_metrics(
        tp=summary["true_positives"],
        tn=summary["true_negatives"],
        fp=summary["false_positives"],
        fn=summary["false_negatives"]
    )


def save_metrics(metrics, path=METRICS_PATH,
                 threshold=60):

    path = Path(path)

    report = {
        "dataset": "development",
        "evaluation": "baseline",
        "threshold": threshold,
        "metric_scale": "0 to 1",
        "zero_division": 0,
        "metrics": metrics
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

            json.dump(report, file, indent=4)

        temporary_path.replace(path)

    finally:

        if temporary_path.exists():
            temporary_path.unlink()


def main():

    try:

        with RESULTS_PATH.open(
            "r",
            encoding="utf-8"
        ) as file:

            report = json.load(file)

        if report["dataset"] != "development":
            raise ValueError(
                "Expected development dataset results."
            )

        if report["threshold"] != 60:
            raise ValueError(
                "Expected baseline threshold of 60."
            )

        results = report["predictions"]

        if len(results) != 70:
            raise ValueError(
                "Expected 70 development predictions."
            )

        if len({r["id"] for r in results}) != 70:
            raise ValueError(
                "Duplicate prediction IDs."
            )

        if any(r["threshold"] != 60 for r in results):
            raise ValueError(
                "Inconsistent prediction thresholds."
            )

        metrics = calculate_metrics_from_results(
            results
        )

        save_metrics(
            metrics,
            threshold=report["threshold"]
        )

        print("BASELINE PERFORMANCE METRICS")
        print("Threshold:", report["threshold"])

        for key, value in metrics.items():

            if isinstance(value, float):
                print(f"{key}: {value * 100:.2f}%")

            else:
                print(f"{key}: {value}")

        print(f"Report saved: {METRICS_PATH}")

        return 0

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError
    ) as error:

        print(f"METRICS FAILED: {error}")

        return 1


if __name__ == "__main__":
    raise SystemExit(main())
