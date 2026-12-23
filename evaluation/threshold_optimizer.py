
import json
from pathlib import Path

from evaluation.evaluation_engine import (
    validate_threshold,
    predict_label,
    classify_prediction
)

from evaluation.metrics import (
    calculate_metrics_from_results
)

from evaluation.error_analysis import (
    validate_predictions
)


BASE_DIR = Path(__file__).resolve().parent

RESULTS_PATH = (
    BASE_DIR / "reports" / "development_results.json"
)

OPTIMIZATION_PATH = (
    BASE_DIR / "reports" / "threshold_optimization.json"
)

BASELINE_THRESHOLD = 60


def reclassify_predictions(results, threshold):

    validate_threshold(threshold)

    updated_results = []

    for result in results:

        predicted_label = predict_label(
            result["risk_score"],
            threshold
        )

        actual_label = result["actual_label"]

        updated = {
            **result,
            "threshold": threshold,
            "predicted_label": predicted_label,
            "correct": actual_label == predicted_label,
            "outcome": classify_prediction(
                actual_label,
                predicted_label
            )
        }

        updated_results.append(updated)

    return updated_results


def evaluate_threshold(results, threshold):

    predictions = reclassify_predictions(
        results,
        threshold
    )

    metrics = calculate_metrics_from_results(
        predictions
    )

    return {
        "threshold": threshold,
        "metrics": metrics
    }


def evaluate_all_thresholds(results):

    if not results:
        raise ValueError(
            "Cannot optimize an empty dataset."
        )

    validate_predictions(
        results,
        BASELINE_THRESHOLD
    )

    return [
        evaluate_threshold(results, threshold)
        for threshold in range(101)
    ]


def rank_thresholds(threshold_results):

    return sorted(
        threshold_results,
        key=lambda result: (
            result["metrics"]["f1_score"],
            result["metrics"]["recall"],
            result["metrics"]["precision"],
            result["metrics"]["accuracy"],
            result["threshold"]
        ),
        reverse=True
    )


def select_best_threshold(threshold_results):

    if not threshold_results:
        raise ValueError(
            "No threshold results available."
        )

    return rank_thresholds(threshold_results)[0]


def compare_metrics(baseline, optimized):

    metric_names = [
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "specificity",
        "false_positive_rate",
        "false_negative_rate",
        "error_rate",
        "balanced_accuracy"
    ]

    return {
        name: {
            "baseline": baseline["metrics"][name],
            "optimized": optimized["metrics"][name],
            "difference": (
                optimized["metrics"][name]
                - baseline["metrics"][name]
            )
        }
        for name in metric_names
    }


def build_optimization_report(results):

    threshold_results = evaluate_all_thresholds(
        results
    )

    ranked = rank_thresholds(
        threshold_results
    )

    baseline = threshold_results[
        BASELINE_THRESHOLD
    ]

    optimized = select_best_threshold(
        threshold_results
    )

    return {
        "dataset": "development",
        "total_samples": len(results),
        "thresholds_evaluated": len(
            threshold_results
        ),
        "selection_policy": [
            "maximize_f1_score",
            "maximize_recall",
            "maximize_precision",
            "maximize_accuracy",
            "prefer_higher_threshold"
        ],
        "baseline": baseline,
        "optimized": optimized,
        "comparison": compare_metrics(
            baseline,
            optimized
        ),
        "top_10_thresholds": ranked[:10],
        "all_thresholds": threshold_results
    }


def save_optimization_report(
    report,
    path=OPTIMIZATION_PATH
):

    path = Path(path)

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

            baseline_report = json.load(file)

        if baseline_report["dataset"] != "development":
            raise ValueError(
                "Expected development results."
            )

        if baseline_report["threshold"] != BASELINE_THRESHOLD:
            raise ValueError(
                "Unexpected baseline threshold."
            )

        results = baseline_report["predictions"]

        if len(results) != 70:
            raise ValueError(
                "Expected 70 development predictions."
            )

        report = build_optimization_report(
            results
        )

        save_optimization_report(report)

        print("THRESHOLD OPTIMIZATION COMPLETED")

        print(
            "Thresholds evaluated:",
            report["thresholds_evaluated"]
        )

        print(
            "Baseline threshold:",
            report["baseline"]["threshold"]
        )

        print(
            "Selected threshold:",
            report["optimized"]["threshold"]
        )

        print("\nPERFORMANCE COMPARISON")

        for name, values in report["comparison"].items():

            print(
                f"{name}: "
                f"{values['baseline']:.2%} -> "
                f"{values['optimized']:.2%} "
                f"({values['difference'] * 100:+.2f} pp)"
            )

        print("\nTOP 10 THRESHOLDS")

        for result in report["top_10_thresholds"]:

            metrics = result["metrics"]

            print(
                f"Threshold {result['threshold']:3}: "
                f"Accuracy={metrics['accuracy']:.2%}, "
                f"Precision={metrics['precision']:.2%}, "
                f"Recall={metrics['recall']:.2%}, "
                f"F1={metrics['f1_score']:.2%}"
            )

        print(
            f"\nReport saved: {OPTIMIZATION_PATH}"
        )

        return 0

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError
    ) as error:

        print(
            f"OPTIMIZATION FAILED: {error}"
        )

        return 1


if __name__ == "__main__":
    raise SystemExit(main())
