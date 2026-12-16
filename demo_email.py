
from backend.pipeline import analyze_email
from pprint import pprint

# Paste a real email below
raw_email = """



None selected

Skip to content
Using Gmail with screen readers
1 of 2,401
lagerhelfer in Bedburg: Lagerhelfer (m/w/d) at Logistik PLUS e. K.
Inbox

Indeed <donotreply@jobalert.indeed.com> Unsubscribe
15 Dec 2026, 19:45 (16 hours ago)
to me

 
 
Indeed Logo	
Find Jobs

Sign in

1 new lagerhelfer job in Bedburg
These jobs match your saved job alert ¹

Lagerhelfer (m/w/d)
Logistik PLUS e. K.

Bedburg

15,60 € – 15,70 € pro Monat

 	
Easily apply

4 days ago

View all jobs
View jobs: since yesterday - for last 7 days

Manage your job alert settings 

Do not share this email

This email contains secure links that are personalized for you. Please do not share this email or links with others.

Salaries estimated if unavailable. When a job posting doesn't include a salary, we estimate it by looking at similar jobs. Estimated salaries are not endorsed by the companies offering those positions and may vary from actual salaries.

¹ Displayed here are Job Ads that match the job alert query you saved. Indeed may be compensated by these employers, helping keep Indeed free for jobseekers. Indeed ranks Job Ads based on a combination of employer bids and relevance, such as your search terms and other activity on Indeed. For more information, see the Indeed Terms of Service

 
Indeed home
© 2026 Indeed Deutschland GmbH
Theo-Champion-Straße 2, 40549 Düsseldorf, Germany

Indeed processes and analyzes your activity in this email.

Indeed

Privacy Policy

Terms

Help

Unsubscribe

 


 


 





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
