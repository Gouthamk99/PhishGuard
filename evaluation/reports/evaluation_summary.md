# PhishGuard - Evaluation Report v1.0

## 1. Benchmark methodology

- Synthetic benchmark: 100 emails.
- Development subset: 70 emails.
- Holdout subset: 30 emails.
- Both subsets have balanced class distributions.
- Category-stratified split with seed 42.
- Baseline threshold: 60.
- Selected threshold: 15.
- Selection objective: maximize development F1-score.
- Candidate thresholds: 101.
- Holdout threshold was frozen before final evaluation.
- Existing risk scores were reused for threshold comparison.

## 2. Performance comparison

| Metric | Dev baseline | Dev optimized | Holdout baseline | Holdout optimized |
|---|---:|---:|---:|---:|
| Accuracy | 54.29% | 78.57% | 63.33% | 63.33% |
| Precision | 100.00% | 91.67% | 100.00% | 66.67% |
| Recall | 8.57% | 62.86% | 26.67% | 53.33% |
| F1 Score | 15.79% | 74.58% | 42.11% | 59.26% |
| Specificity | 100.00% | 94.29% | 100.00% | 73.33% |
| False Positive Rate | 0.00% | 5.71% | 0.00% | 26.67% |
| False Negative Rate | 91.43% | 37.14% | 73.33% | 46.67% |
| Balanced Accuracy | 54.29% | 78.57% | 63.33% | 63.33% |

## 3. Confusion matrices

| Dataset | Threshold | TP | TN | FP | FN |
|---|---:|---:|---:|---:|---:|
| Development | 60 | 3 | 35 | 0 | 32 |
| Development | 15 | 22 | 33 | 2 | 13 |
| Holdout | 60 | 4 | 15 | 0 | 11 |
| Holdout | 15 | 8 | 11 | 4 | 7 |

## 4. Holdout target assessment

| Metric | Target | Actual | Status |
|---|---:|---:|---|
| Accuracy | >= 85% | 63.33% | NOT MET |
| Precision | >= 85% | 66.67% | NOT MET |
| Recall | >= 90% | 53.33% | NOT MET |
| F1 Score | >= 85% | 59.26% | NOT MET |
| False Negative Rate | <= 10% | 46.67% | NOT MET |

Targets achieved: 0/5.

## 5. Findings

- Development F1-score: 15.79% to 74.58%.
- Holdout F1-score: 42.11% to 59.26%.
- Holdout accuracy: 63.33% to 63.33%.
- Holdout false negatives: 11 to 7.
- Holdout false positives: 0 to 4.
- Threshold optimization alone is insufficient.

## 6. Limitations

- The dataset is small, synthetic and manually labelled.
- Labels are intended scenarios, not verified real-world attacks.
- Difficulty labels are provisional.
- Email templates and sender domains lack diversity.
- Legitimate URL-containing emails are underrepresented.
- The original dataset was reviewed before evaluation.
- Risk scores are heuristic, not calibrated probabilities.
- Attachment analysis is metadata-only.
- The experimental threshold does not change application risk bands.
- Functional test success does not establish detection accuracy.
- PH001 belongs to the holdout subset and was evaluated during earlier engine testing. The holdout is therefore not fully blind.

## 7. Future improvements

- Expand credential and social-engineering detection.
- Improve contextual analysis to reduce false positives.
- Improve sender impersonation and URL detection.
- Include more realistic legitimate emails with URLs.
- Create a larger independent benchmark.
- Evaluate future detector changes as a separate version.
- Preserve the original evaluation results.

## 8. Conclusion

PhishGuard is a functional educational cybersecurity prototype. Evaluation v1.0 demonstrates measurable limitations and does not establish production readiness.

## 9. Integrity

- Frozen input fingerprints verified.
- Original holdout report fingerprint verified.
- Metrics recalculated from stored predictions.
- No new email analysis performed.
