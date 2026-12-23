
import json
from pathlib import Path
from collections import Counter, defaultdict
from statistics import mean, median

from evaluation.metrics import calculate_metrics_from_results
from evaluation.evaluation_engine import (
    predict_label,
    classify_prediction
)


BASE_DIR = Path(__file__).resolve().parent

RESULTS_PATH = (
    BASE_DIR / "reports" / "development_results.json"
)

ERROR_REPORT_PATH = (
    BASE_DIR / "reports" / "error_analysis.json"
)


def validate_predictions(results, threshold=60):

    if not isinstance(results, list):
        raise ValueError("Predictions must be a list.")

    seen_ids = set()

    for result in results:

        sample_id = result["id"]

        if sample_id in seen_ids:
            raise ValueError("Duplicate prediction ID.")

        seen_ids.add(sample_id)

        if result["threshold"] != threshold:
            raise ValueError("Inconsistent threshold.")

        expected_label = predict_label(
            result["risk_score"],
            threshold
        )

        if result["predicted_label"] != expected_label:
            raise ValueError("Inconsistent predicted label.")

        expected_outcome = classify_prediction(
            result["actual_label"],
            result["predicted_label"]
        )

        if result["outcome"] != expected_outcome:
            raise ValueError("Inconsistent prediction outcome.")

        if result["correct"] != (
            result["actual_label"] == result["predicted_label"]
        ):
            raise ValueError("Inconsistent correctness flag.")


def extract_errors(results):

    return {
        "false_positives": [
            result for result in results
            if result["outcome"] == "FP"
        ],
        "false_negatives": [
            result for result in results
            if result["outcome"] == "FN"
        ]
    }


def analyze_by_group(results, field):

    groups = defaultdict(list)

    for result in results:
        groups[result[field]].append(result)

    return {
        name: calculate_metrics_from_results(samples)
        for name, samples in sorted(groups.items())
    }


def score_statistics(scores):

    if not scores:
        return {
            "count": 0,
            "minimum": None,
            "maximum": None,
            "mean": None,
            "median": None
        }

    return {
        "count": len(scores),
        "minimum": min(scores),
        "maximum": max(scores),
        "mean": mean(scores),
        "median": median(scores)
    }


def analyze_score_distribution(results):

    distribution = {}

    for label in ["phishing", "legitimate"]:

        scores = [
            result["risk_score"]
            for result in results
            if result["actual_label"] == label
        ]

        distribution[label] = {
            "statistics": score_statistics(scores),
            "frequencies": dict(
                sorted(Counter(scores).items())
            ),
            "risk_bands": {
                "low": sum(s < 30 for s in scores),
                "medium": sum(30 <= s < 60 for s in scores),
                "high": sum(s >= 60 for s in scores)
            }
        }

    return distribution


def analyze_indicators(results):

    indicator_counts = Counter()
    zero_indicator_samples = []

    for result in results:

        indicators = result["indicators"]

        active_indicators = [
            name
            for name, value in indicators.items()
            if value > 0
        ]

        indicator_counts.update(active_indicators)

        if not active_indicators:
            zero_indicator_samples.append(result["id"])

    return {
        "total_samples": len(results),
        "indicator_presence": dict(
            sorted(indicator_counts.items())
        ),
        "zero_indicator_count": len(
            zero_indicator_samples
        ),
        "zero_indicator_samples": zero_indicator_samples
    }


def build_error_analysis(results, threshold=60):

    validate_predictions(results, threshold)

    errors = extract_errors(results)

    false_negatives = errors["false_negatives"]
    false_positives = errors["false_positives"]

    return {
        "dataset": "development",
        "threshold": threshold,
        "overall_metrics": calculate_metrics_from_results(
            results
        ),
        "false_negative_count": len(false_negatives),
        "false_positive_count": len(false_positives),
        "category_analysis": analyze_by_group(
            results, "category"
        ),
        "difficulty_analysis": analyze_by_group(
            results, "difficulty"
        ),
        "score_distribution": analyze_score_distribution(
            results
        ),
        "false_negative_scores": score_statistics([
            result["risk_score"]
            for result in false_negatives
        ]),
        "false_negative_indicators": analyze_indicators(
            false_negatives
        ),
        "false_positive_indicators": analyze_indicators(
            false_positives
        ),
        "false_negatives": false_negatives,
        "false_positives": false_positives
    }


def save_error_analysis(report, path=ERROR_REPORT_PATH):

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

            baseline = json.load(file)

        if baseline["dataset"] != "development":
            raise ValueError("Expected development results.")

        if baseline["threshold"] != 60:
            raise ValueError("Expected baseline threshold.")

        results = baseline["predictions"]

        if len(results) != 70:
            raise ValueError("Expected 70 predictions.")

        report = build_error_analysis(results, 60)

        save_error_analysis(report)

        print("ERROR ANALYSIS COMPLETED")

        print(
            "False negatives:",
            report["false_negative_count"]
        )

        print(
            "False positives:",
            report["false_positive_count"]
        )

        print("\nCATEGORY ANALYSIS")

        for category, metrics in (
            report["category_analysis"].items()
        ):

            print(
                f"{category}: "
                f"TP={metrics['true_positives']}, "
                f"TN={metrics['true_negatives']}, "
                f"FP={metrics['false_positives']}, "
                f"FN={metrics['false_negatives']}, "
                f"Accuracy={metrics['accuracy']:.2%}"
            )

        print("\nDIFFICULTY ANALYSIS")

        for difficulty, metrics in (
            report["difficulty_analysis"].items()
        ):

            print(
                f"{difficulty}: "
                f"Accuracy={metrics['accuracy']:.2%}, "
                f"Recall={metrics['recall']:.2%}"
            )

        print("\nRISK SCORE DISTRIBUTION")

        print(json.dumps(
            report["score_distribution"],
            indent=4
        ))

        print("\nFALSE NEGATIVE INDICATORS")

        print(json.dumps(
            report["false_negative_indicators"],
            indent=4
        ))

        print(f"\nReport saved: {ERROR_REPORT_PATH}")

        return 0

    except (
        OSError,
        ValueError,
        KeyError,
        TypeError
    ) as error:

        print(f"ERROR ANALYSIS FAILED: {error}")

        return 1


if __name__ == "__main__":
    raise SystemExit(main())
