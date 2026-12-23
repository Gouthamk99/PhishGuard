
import json
import hashlib
from pathlib import Path
from collections import Counter

from evaluation.dataset_validator import (
    load_dataset,
    validate_dataset
)

from evaluation.evaluation_engine import (
    evaluate_sample
)

from evaluation.error_analysis import (
    validate_predictions
)

from evaluation.threshold_optimizer import (
    reclassify_predictions,
    compare_metrics
)

from evaluation.metrics import (
    calculate_metrics_from_results
)


BASE_DIR = Path(__file__).resolve().parent
PROJECT_DIR = BASE_DIR.parent

HOLDOUT_PATH = BASE_DIR / "datasets" / "holdout.json"

CONFIG_PATH = BASE_DIR / "selected_threshold.json"

REPORT_PATH = (
    BASE_DIR / "reports" / "holdout_results.json"
)

OPTIMIZATION_PATH = (
    BASE_DIR / "reports" / "threshold_optimization.json"
)

EXPECTED_HASHES = {
    "evaluation/datasets/development.json":
        "B89EB24D599D1EF924F365A171847C7CBF10696577DF3C2A8A6AB3B0A07729CE",

    "evaluation/datasets/email_dataset.json":
        "7940E045AEFA7D8C29150882D5F65E4BCAD81A0F3369A3BD818860B36FAB867B",

    "evaluation/datasets/holdout.json":
        "F3EB5B718A8224745BFB31F0D86D45576267068C1ADC24D0CE02AA8C107CE756",

    "evaluation/selected_threshold.json":
        "11CE2539561B2F063F9584BDB4F73E401E6797658D3B2299431BF7D487CDA412",

    "evaluation/reports/threshold_optimization.json":
        "4531E38377912D414E4D23E2F8197A3C97F4BE9AF34F5C34179D3CE3520AE00E",

    "evaluation/reports/baseline_metrics.json":
        "4EC784302935D651BAF51CD5A437BABE70D9C320A24D634AF889653FBFCF0DAC",

    "evaluation/reports/development_results.json":
        "4E540CF0C6164593F866CE38E9072CF46E5F758243D53533280DE9BF0B796392",

    "evaluation/reports/error_analysis.json":
        "60378A9F5D00282A78BA5D298E5B503F8B126A8E7FEAB32A96AD460076C8E6AA",

    "analyzer.py":
        "6EF82653991452403216D7A2DB59625611E68BD9D4FAEF321985F94F33D63521",

    "attachment_analyzer.py":
        "F3B53FA1EE17BAD50998550527669006A4874E6DBBF24E76A773222DCC0D2FA9"
}


def calculate_file_hash(path):

    return hashlib.sha256(
        Path(path).read_bytes()
    ).hexdigest().upper()


def verify_frozen_files():

    verified = {}

    for filename, expected in EXPECTED_HASHES.items():

        path = PROJECT_DIR / filename

        actual = calculate_file_hash(path)

        if actual != expected:
            raise ValueError(
                f"Integrity check failed: {filename}"
            )

        verified[filename] = actual

    return verified


def load_frozen_configuration():

    with CONFIG_PATH.open(
        "r", encoding="utf-8"
    ) as file:

        config = json.load(file)

    if config["status"] != "frozen":
        raise ValueError(
            "Threshold configuration is not frozen."
        )

    if config["selection_dataset"] != "development":
        raise ValueError(
            "Invalid threshold selection dataset."
        )

    if config["baseline_threshold"] != 60:
        raise ValueError(
            "Unexpected baseline threshold."
        )

    if config["selected_threshold"] != 15:
        raise ValueError(
            "Unexpected selected threshold."
        )

    with OPTIMIZATION_PATH.open(
        "r", encoding="utf-8"
    ) as file:

        optimization = json.load(file)

    if (
        config["selected_threshold"]
        != optimization["optimized"]["threshold"]
    ):
        raise ValueError(
            "Threshold configuration mismatch."
        )

    return config


def validate_holdout_dataset(dataset):

    errors = validate_dataset(
        dataset,
        expected_per_category=3
    )

    if errors:
        raise ValueError(
            "Holdout validation failed: "
            + "; ".join(errors)
        )

    if len(dataset) != 30:
        raise ValueError(
            "Expected 30 holdout samples."
        )

    labels = Counter(
        sample["label"]
        for sample in dataset
    )

    if labels != {
        "phishing": 15,
        "legitimate": 15
    }:
        raise ValueError(
            "Invalid holdout label distribution."
        )

    development = load_dataset(
        BASE_DIR / "datasets" / "development.json"
    )

    development_ids = {
        sample["id"]
        for sample in development
    }

    holdout_ids = {
        sample["id"]
        for sample in dataset
    }

    if development_ids & holdout_ids:
        raise ValueError(
            "Development and holdout ID overlap."
        )


def evaluate_holdout(dataset, config):

    validate_holdout_dataset(dataset)

    baseline_threshold = config["baseline_threshold"]

    selected_threshold = config["selected_threshold"]

    # Analyze each email exactly once.
    baseline_predictions = [
        evaluate_sample(sample, baseline_threshold)
        for sample in dataset
    ]

    validate_predictions(
        baseline_predictions,
        baseline_threshold
    )

    # Reuse the same risk scores.
    optimized_predictions = reclassify_predictions(
        baseline_predictions,
        selected_threshold
    )

    validate_predictions(
        optimized_predictions,
        selected_threshold
    )

    baseline = {
        "threshold": baseline_threshold,
        "metrics": calculate_metrics_from_results(
            baseline_predictions
        )
    }

    optimized = {
        "threshold": selected_threshold,
        "metrics": calculate_metrics_from_results(
            optimized_predictions
        )
    }

    return {
        "dataset": "holdout",
        "benchmark_type": "synthetic",
        "total_samples": len(dataset),
        "threshold_selection_dataset": "development",
        "baseline": baseline,
        "optimized": optimized,
        "comparison": compare_metrics(
            baseline,
            optimized
        ),
        "baseline_predictions": baseline_predictions,
        "optimized_predictions": optimized_predictions
    }


def save_holdout_report(report, path=REPORT_PATH):

    path = Path(path)

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    # Exclusive creation prevents accidental overwrite.
    with path.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=4)


def main():

    try:

        if REPORT_PATH.exists():
            raise ValueError(
                "Holdout report already exists. "
                "Repeated evaluation is blocked."
            )

        verified = verify_frozen_files()

        print(
            "Frozen file integrity: PASS"
        )

        print(
            "Verified files:", len(verified)
        )

        config = load_frozen_configuration()

        print(
            "Frozen threshold:",
            config["selected_threshold"]
        )

        dataset = load_dataset(HOLDOUT_PATH)

        report = evaluate_holdout(
            dataset,
            config
        )

        # Confirm inputs remained unchanged.
        verify_frozen_files()

        report["verified_input_hashes"] = verified

        save_holdout_report(report)

        print("\nHOLDOUT EVALUATION COMPLETED")

        print(
            "Total samples:",
            report["total_samples"]
        )

        for name in ["baseline", "optimized"]:

            result = report[name]

            print(
                f"\n{name.upper()} "
                f"(Threshold {result['threshold']})"
            )

            for metric, value in result["metrics"].items():

                if isinstance(value, float):
                    print(f"{metric}: {value:.2%}")
                else:
                    print(f"{metric}: {value}")

        print("\nPERFORMANCE COMPARISON")

        for name, values in report["comparison"].items():

            print(
                f"{name}: "
                f"{values['baseline']:.2%} -> "
                f"{values['optimized']:.2%} "
                f"({values['difference'] * 100:+.2f} pp)"
            )

        print(f"\nReport saved: {REPORT_PATH}")

        return 0

    except Exception as error:

        print(
            f"HOLDOUT EVALUATION FAILED: {error}"
        )

        return 1


if __name__ == "__main__":
    raise SystemExit(main())
