
from backend.input_sanitizer import process_email
from backend.feature_parser import parse_email_features
from backend.raw_email_parser import parse_raw_email
from backend.heuristic_scorer import calculate_risk_score
from backend.risk_classifier import classify_risk

def check_evidence_availability(email):

    # Check whether subject contains information
    has_subject = bool(email.get("subject", "").strip())

    # Check whether body contains information
    body = (
        email.get("original_body")
        or email.get("cleaned_body")
        or email.get("body")
        or ""
    )

    has_body = bool(body.strip())

    # Check whether links are available
    has_links = bool(email.get("links", []))

    # Check whether attachments are available
    has_attachments = bool(email.get("attachments", []))

    # At least one useful source of evidence is required
    if has_subject or has_body or has_links or has_attachments:
        return "sufficient_data"

    return "insufficient_data"

def analyze_email(email):
    
    # Step 0: Convert raw email text into structured data
    if isinstance(email, str):
        try:
            email = parse_raw_email(email)
        except (TypeError, ValueError) as error:
            return {
                "success": False,
                "error": str(error)
            }

    # Step 1: Validate and sanitize the email
    processed = process_email(email)

    if not processed["success"]:
        return {
            "success": False,
            "error": processed["error"]
        }

    # Step 2: Check evidence availability
    evidence_status = check_evidence_availability(
        processed["data"]
    )

    # Step 3: Extract email features
    features = parse_email_features(processed["data"])

    # Step 3.1: Preserve additional raw email information
    # Step 3.1: Preserve additional raw email and sanitization information
    features.update({
        "date": email.get("date"),
        "email_warnings": email.get("email_warnings", []),
        "quoted_messages": email.get("quoted_messages", []),
        "input_format": email.get("input_format", "unknown"),
        "raw_text": email.get("raw_text", "")
    })

    features.update({
        "cleaned_body": processed["data"]["cleaned_body"],
        "script_detected": processed["data"]["script_detected"],
        "sanitization_warnings": processed["data"]["sanitization_warnings"],
        "body_truncated": processed["data"]["body_truncated"],
    })

    # Step 4: Calculate phishing risk score
    scoring_result = calculate_risk_score(features)

    # Step 5: Classify risk level
    risk_level = classify_risk(scoring_result["score"])

    # Step 6: Return complete analysis results
    return {
        "success": True,
        "status": "analysis_complete",
        "evidence_status": evidence_status,
        "data": {
            **features,
            "raw_score": scoring_result["raw_score"],
            "score": scoring_result["score"],
            "risk_level": risk_level,
            "triggered_rules": scoring_result["triggered_rules"],
            "rules_checked": scoring_result["rules_checked"]
        }
    }