
import json
from pathlib import Path

from backend.pipeline import analyze_email


# Load the 90-email test corpus
CORPUS_PATH = Path("data/test_corpus_90.json")

with CORPUS_PATH.open("r", encoding="utf-8") as file:
    corpus = json.load(file)


# Evaluation counters
total = len(corpus["emails"])
passed = 0
analysis_failed = 0

true_positive = 0
true_negative = 0
false_positive = 0
false_negative = 0


print("=" * 65)
print(f"MAILSENTRY - {total} EMAIL CORPUS EVALUATION")
print("=" * 65)


for email in corpus["emails"]:

    email_id = email["id"]
    expected = email["expected"]

    # Copy the input so the original corpus is not modified
    email_input = dict(email["input"])

    # Shobhit's corpus uses "urls".
    # Our backend expects "links".
    if "urls" in email_input and "links" not in email_input:
        email_input["links"] = email_input["urls"]

    # Analyse the email
    result = analyze_email(email_input)

    if not result.get("success"):
        analysis_failed += 1
        print(f"\n{email_id}: ANALYSIS FAILED")
        continue

    actual_data = result["data"]

    # Compare triggered rules
    expected_rules = set(expected["rules_triggered"])

    actual_rules = {
        rule["rule_id"]
        for rule in actual_data["triggered_rules"]
        if rule["triggered"]
    }

    rules_match = expected_rules == actual_rules

    # Compare scores and risk level
    raw_match = actual_data["raw_score"] == expected["raw_score"]
    score_match = actual_data["score"] == expected["final_score"]
    risk_match = actual_data["risk_level"] == expected["risk_tier"]

    email_passed = (
        rules_match
        and raw_match
        and score_match
        and risk_match
    )

    if email_passed:
        passed += 1

    print(f"\n{email_id} - {'PASS' if email_passed else 'FAIL'}")
    print("Expected score:", expected["final_score"])
    print("Actual score:", actual_data["score"])
    print("Expected risk:", expected["risk_tier"])
    print("Actual risk:", actual_data["risk_level"])

    if not rules_match:
        print("Missing rules:", sorted(expected_rules - actual_rules))
        print("Unexpected rules:", sorted(actual_rules - expected_rules))

    if not raw_match:
        print("Expected raw score:", expected["raw_score"])
        print("Actual raw score:", actual_data["raw_score"])

    # Binary classification
    actual_positive = (
        actual_data["risk_level"] in ["Medium", "High"]
    )

    expected_positive = (
        email["ground_truth_label"] == "malicious"
    )

    if actual_positive and expected_positive:
        true_positive += 1

    elif not actual_positive and not expected_positive:
        true_negative += 1

    elif actual_positive and not expected_positive:
        false_positive += 1

    else:
        false_negative += 1


# Final evaluation report
match_rate = (passed / total) * 100 if total else 0

print("\n" + "=" * 65)
print("EVALUATION SUMMARY")
print("=" * 65)

print(f"Total emails: {total}")
print(f"Passed: {passed}")
print(f"Failed: {total - passed}")
print(f"Analysis failures: {analysis_failed}")
print(f"Expected-output match rate: {match_rate:.2f}%")

print("\nCONFUSION MATRIX")
print("-" * 40)
print(f"True Positives:  {true_positive}")
print(f"True Negatives:  {true_negative}")
print(f"False Positives: {false_positive}")
print(f"False Negatives: {false_negative}")

print("\nEvaluation completed.")
