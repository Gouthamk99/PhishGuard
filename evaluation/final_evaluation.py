
import json
from pathlib import Path

from evaluation.dataset_validator import load_dataset

from evaluation.error_analysis import validate_predictions

from evaluation.metrics import calculate_metrics_from_results

from evaluation.threshold_optimizer import (
    reclassify_predictions,
    build_optimization_report,
    compare_metrics
)

from evaluation.holdout_evaluator import (
    verify_frozen_files,
    calculate_file_hash,
    load_frozen_configuration
)


BASE_DIR = Path(__file__).resolve().parent
REPORTS_DIR = BASE_DIR / "reports"

SUMMARY_PATH = REPORTS_DIR / "evaluation_summary.md"

EXPECTED_HOLDOUT_HASH = (
    "3F3C865F7A6AF31176BC4503DF7537F354"
    "E1CCEE506BCCF2D02ECAE5F6AE6381"
)

TARGETS = {
    "accuracy": 0.85,
    "precision": 0.85,
    "recall": 0.90,
    "f1_score": 0.85,
    "false_negative_rate": 0.10
}


def require(condition, message):

    if not condition:
        raise ValueError(message)


def read_report(filename):

    path = REPORTS_DIR / filename

    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def verify_prediction_membership(predictions, dataset):

    expected = {
        sample["id"]: (
            sample["label"],
            sample["category"],
            sample["difficulty"]
        )
        for sample in dataset
    }

    actual = {
        result["id"]: (
            result["actual_label"],
            result["category"],
            result["difficulty"]
        )
        for result in predictions
    }

    require(
        len(predictions) == len(dataset),
        "Prediction count mismatch."
    )

    require(
        actual == expected,
        "Prediction membership mismatch."
    )


def verify_metrics(predictions, expected, threshold):

    validate_predictions(predictions, threshold)

    calculated = calculate_metrics_from_results(
        predictions
    )

    require(
        calculated == expected,
        "Stored metrics do not match predictions."
    )

    return calculated


def verify_evaluation_reports():

    verify_frozen_files()

    config = load_frozen_configuration()

    holdout_path = REPORTS_DIR / "holdout_results.json"

    require(
        calculate_file_hash(holdout_path)
        == EXPECTED_HOLDOUT_HASH,
        "Holdout report integrity failure."
    )

    development = read_report(
        "development_results.json"
    )

    baseline = read_report(
        "baseline_metrics.json"
    )

    errors = read_report(
        "error_analysis.json"
    )

    optimization = read_report(
        "threshold_optimization.json"
    )

    holdout = read_report(
        "holdout_results.json"
    )

    development_dataset = load_dataset(
        BASE_DIR / "datasets" / "development.json"
    )

    holdout_dataset = load_dataset(
        BASE_DIR / "datasets" / "holdout.json"
    )

    development_predictions = development["predictions"]

    require(
        development["dataset"] == "development"
        and development["threshold"] == 60,
        "Invalid development report metadata."
    )

    require(
        holdout["dataset"] == "holdout"
        and holdout["total_samples"] == 30,
        "Invalid holdout report metadata."
    )

    verify_prediction_membership(
        development_predictions,
        development_dataset
    )

    development_baseline = verify_metrics(
        development_predictions,
        baseline["metrics"],
        60
    )

    require(
        errors["overall_metrics"] == development_baseline,
        "Error analysis metrics mismatch."
    )

    require(
        errors["false_negative_count"]
        == development_baseline["false_negatives"],
        "False negative count mismatch."
    )

    require(
        errors["false_positive_count"]
        == development_baseline["false_positives"],
        "False positive count mismatch."
    )

    recalculated_optimization = build_optimization_report(
        development_predictions
    )

    require(
        recalculated_optimization == optimization,
        "Threshold optimization report mismatch."
    )

    selected = config["selected_threshold"]

    require(
        selected == optimization["optimized"]["threshold"],
        "Selected threshold mismatch."
    )

    require(
        all(
            value == optimization["optimized"]["metrics"][key]
            for key, value in config["development_metrics"].items()
        ),
        "Frozen development metrics mismatch."
    )

    holdout_baseline_predictions = holdout[
        "baseline_predictions"
    ]

    holdout_optimized_predictions = holdout[
        "optimized_predictions"
    ]

    verify_prediction_membership(
        holdout_baseline_predictions,
        holdout_dataset
    )

    verify_prediction_membership(
        holdout_optimized_predictions,
        holdout_dataset
    )

    verify_metrics(
        holdout_baseline_predictions,
        holdout["baseline"]["metrics"],
        60
    )

    verify_metrics(
        holdout_optimized_predictions,
        holdout["optimized"]["metrics"],
        selected
    )

    require(
        holdout["baseline"]["threshold"] == 60
        and holdout["optimized"]["threshold"] == selected,
        "Holdout threshold mismatch."
    )

    require(
        reclassify_predictions(
            holdout_baseline_predictions,
            selected
        ) == holdout_optimized_predictions,
        "Holdout reclassification mismatch."
    )

    require(
        compare_metrics(
            holdout["baseline"],
            holdout["optimized"]
        ) == holdout["comparison"],
        "Holdout comparison mismatch."
    )

    require(
        not (
            {s["id"] for s in development_dataset}
            & {s["id"] for s in holdout_dataset}
        ),
        "Dataset ID overlap."
    )

    return {
        "development_baseline": development_baseline,
        "development_optimized":
            optimization["optimized"]["metrics"],
        "holdout_baseline":
            holdout["baseline"]["metrics"],
        "holdout_optimized":
            holdout["optimized"]["metrics"],
        "selected_threshold": selected,
        "thresholds_evaluated":
            optimization["thresholds_evaluated"],
        "ph001_in_holdout": any(
            s["id"] == "PH001"
            for s in holdout_dataset
        )
    }


def assess_targets(metrics):

    results = {}

    for name, target in TARGETS.items():

        actual = metrics[name]

        if name == "false_negative_rate":
            passed = actual <= target
        else:
            passed = actual >= target

        results[name] = {
            "target": target,
            "actual": actual,
            "passed": passed
        }

    return results


def build_summary(results):

    db = results["development_baseline"]
    do = results["development_optimized"]
    hb = results["holdout_baseline"]
    ho = results["holdout_optimized"]

    lines = [
        "# PhishGuard - Evaluation Report v1.0",
        "",
        "## 1. Benchmark methodology",
        "",
        "- Synthetic benchmark: 100 emails.",
        "- Development subset: 70 emails.",
        "- Holdout subset: 30 emails.",
        "- Both subsets have balanced class distributions.",
        "- Category-stratified split with seed 42.",
        "- Baseline threshold: 60.",
        f"- Selected threshold: {results['selected_threshold']}.",
        "- Selection objective: maximize development F1-score.",
        f"- Candidate thresholds: {results['thresholds_evaluated']}.",
        "- Holdout threshold was frozen before final evaluation.",
        "- Existing risk scores were reused for threshold comparison.",
        "",
        "## 2. Performance comparison",
        "",
        "| Metric | Dev baseline | Dev optimized | "
        "Holdout baseline | Holdout optimized |",
        "|---|---:|---:|---:|---:|"
    ]

    for name in [
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "specificity",
        "false_positive_rate",
        "false_negative_rate",
        "balanced_accuracy"
    ]:

        label = name.replace("_", " ").title()

        lines.append(
            f"| {label} | {db[name]:.2%} | "
            f"{do[name]:.2%} | {hb[name]:.2%} | "
            f"{ho[name]:.2%} |"
        )

    lines.extend([
        "",
        "## 3. Confusion matrices",
        "",
        "| Dataset | Threshold | TP | TN | FP | FN |",
        "|---|---:|---:|---:|---:|---:|"
    ])

    for name, threshold, metrics in [
        ("Development", 60, db),
        ("Development", results["selected_threshold"], do),
        ("Holdout", 60, hb),
        ("Holdout", results["selected_threshold"], ho)
    ]:

        lines.append(
            f"| {name} | {threshold} | "
            f"{metrics['true_positives']} | "
            f"{metrics['true_negatives']} | "
            f"{metrics['false_positives']} | "
            f"{metrics['false_negatives']} |"
        )

    lines.extend([
        "",
        "## 4. Holdout target assessment",
        "",
        "| Metric | Target | Actual | Status |",
        "|---|---:|---:|---|"
    ])

    targets = assess_targets(ho)

    for name, result in targets.items():

        operator = (
            "<=" if name == "false_negative_rate"
            else ">="
        )

        status = (
            "MET" if result["passed"]
            else "NOT MET"
        )

        lines.append(
            f"| {name.replace('_', ' ').title()} | "
            f"{operator} {result['target']:.0%} | "
            f"{result['actual']:.2%} | {status} |"
        )

    passed = sum(
        result["passed"]
        for result in targets.values()
    )

    lines.extend([
        "",
        f"Targets achieved: {passed}/{len(targets)}.",
        "",
        "## 5. Findings",
        "",
        f"- Development F1-score: {db['f1_score']:.2%} "
        f"to {do['f1_score']:.2%}.",
        f"- Holdout F1-score: {hb['f1_score']:.2%} "
        f"to {ho['f1_score']:.2%}.",
        f"- Holdout accuracy: {hb['accuracy']:.2%} "
        f"to {ho['accuracy']:.2%}.",
        f"- Holdout false negatives: "
        f"{hb['false_negatives']} to "
        f"{ho['false_negatives']}.",
        f"- Holdout false positives: "
        f"{hb['false_positives']} to "
        f"{ho['false_positives']}.",
        "- Threshold optimization alone is insufficient.",
        "",
        "## 6. Limitations",
        "",
        "- The dataset is small, synthetic and manually labelled.",
        "- Labels are intended scenarios, not verified real-world attacks.",
        "- Difficulty labels are provisional.",
        "- Email templates and sender domains lack diversity.",
        "- Legitimate URL-containing emails are underrepresented.",
        "- The original dataset was reviewed before evaluation.",
        "- Risk scores are heuristic, not calibrated probabilities.",
        "- Attachment analysis is metadata-only.",
        "- The experimental threshold does not change application risk bands.",
        "- Functional test success does not establish detection accuracy."
    ])

    if results["ph001_in_holdout"]:

        lines.append(
            "- PH001 belongs to the holdout subset and "
            "was evaluated during earlier engine testing. "
            "The holdout is therefore not fully blind."
        )

    lines.extend([
        "",
        "## 7. Future improvements",
        "",
        "- Expand credential and social-engineering detection.",
        "- Improve contextual analysis to reduce false positives.",
        "- Improve sender impersonation and URL detection.",
        "- Include more realistic legitimate emails with URLs.",
        "- Create a larger independent benchmark.",
        "- Evaluate future detector changes as a separate version.",
        "- Preserve the original evaluation results.",
        "",
        "## 8. Conclusion",
        "",
        "PhishGuard is a functional educational cybersecurity "
        "prototype. Evaluation v1.0 demonstrates measurable "
        "limitations and does not establish production readiness.",
        "",
        "## 9. Integrity",
        "",
        "- Frozen input fingerprints verified.",
        "- Original holdout report fingerprint verified.",
        "- Metrics recalculated from stored predictions.",
        "- No new email analysis performed.",
        ""
    ])

    return "\n".join(lines)


def main():

    try:

        results = verify_evaluation_reports()

        print("REPORT CONSISTENCY: PASS")

        summary = build_summary(results)

        SUMMARY_PATH.write_text(
            summary,
            encoding="utf-8"
        )

        print("FINAL EVALUATION SUMMARY GENERATED")

        print(
            "Selected threshold:",
            results["selected_threshold"]
        )

        print(
            "Development accuracy:",
            f"{results['development_optimized']['accuracy']:.2%}"
        )

        print(
            "Holdout accuracy:",
            f"{results['holdout_optimized']['accuracy']:.2%}"
        )

        targets = assess_targets(
            results["holdout_optimized"]
        )

        print(
            "Targets achieved:",
            sum(r["passed"] for r in targets.values()),
            "/",
            len(targets)
        )

        print("Report saved:", SUMMARY_PATH)

        return 0

    except Exception as error:

        print("FINAL EVALUATION FAILED:", error)

        return 1


if __name__ == "__main__":
    raise SystemExit(main())
