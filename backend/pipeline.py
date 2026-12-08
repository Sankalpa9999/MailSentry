


from backend.input_sanitizer import process_email
from backend.feature_parser import parse_email_features



def analyze_email(email):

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

    # Step 4: Return analysis results
    return {
        "success": True,
        "status": "scoring_pending",
        "evidence_status": evidence_status,
        "message": "Feature extraction completed. Risk scoring is not yet available.",
        "data": features
    }

    



from backend.input_sanitizer import process_email
from backend.feature_parser import parse_email_features



def check_evidence_availability(email):

    # Check whether subject contains information
    has_subject = bool(email.get("subject", "").strip())

    # Check whether body contains information
    has_body = bool(email.get("body", "").strip())

    # Check whether links are available
    has_links = bool(email.get("links", []))

    # Check whether attachments are available
    has_attachments = bool(email.get("attachments", []))

    # At least one useful source of evidence is required
    if has_subject or has_body or has_links or has_attachments:
        return "sufficient_data"

    return "insufficient_data"
