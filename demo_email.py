
from backend.pipeline import analyze_email
from pprint import pprint

# Paste a real email below
raw_email = """


From: security@example.com
To: recipient@example.com
Subject: Security notification

Dear Customer,

Please review your account.

<script>
alert("Your account is compromised!");
</script>

Thank you,
Security Team









"""

print("=" * 60)
print("MAILSENTRY - REAL EMAIL ANALYSIS")
print("=" * 60)

result = analyze_email(raw_email)

if not result["success"]:
    print("\nAnalysis failed:")
    print(result["error"])

else:
    data = result["data"]
    
    print("Available result fields:", sorted(data.keys()))

    print("\nANALYSIS RESULT")
    print("-" * 60)

    print("Sender:", data.get("sender"))
    print("Subject:", data.get("subject"))
    print("Date:", data.get("date"))

    print("\nRisk Score:", data.get("score"), "/ 100")
    print("Risk Level:", data.get("risk_level"))

    print("\nTRIGGERED DETECTION RULES")
    print("-" * 60)
    pprint(data.get("triggered_rules", []))

    print("\nALL RULES CHECKED")
    print("-" * 60)
    pprint(data.get("rules_checked", []))

    print("\nSANITIZATION INFORMATION")
    print("-" * 60)
    print("Script detected:", data.get("script_detected"))
    print("Cleaned body:", data.get("cleaned_body"))
    print("Body truncated:", data.get("body_truncated"))
    print("Sanitization warnings:",
          data.get("sanitization_warnings"))
    
    
    print("Extracted links:", data.get("links"))
    print("Extracted attachments:", data.get("attachments"))
    

    print("\nEvidence status:")
    pprint(result.get("evidence_status"))

    print("\n" + "=" * 60)
    print("MAILSENTRY ANALYSIS COMPLETED")
    print("=" * 60)
