# Connect all backend components


from backend.input_sanitizer import clean_text
from backend.input_sanitizer import validate_email



# Input Sanitizer

# email_subject = "   Verify Your Account   "

# result = clean_text(email_subject)

# print(result)



# Input validation

# email = {
#     "sender": "support@example.com",
#     "subject": "Verify your account",
#     "body": "Please verify your account.",
#     "links": ["https://example.com"],
#     "attachments": ["invoice.pdf"]
# }

# is_valid, message = validate_email(email)

# print(is_valid)
# print(message)






# HTML and script sanitization


from backend.input_sanitizer import sanitize_html

# email_body = """
# <p>Your account needs verification.</p>
# <script>alert("Suspicious script")</script>
# <a href="https://example.com">Verify Account</a>
# """

# result = sanitize_html(email_body)

# print("Cleaned email:")
# print(result["cleaned_text"])

# print("Script detected:")
# print(result["script_detected"])



# Combine validation and sanitization



from backend.input_sanitizer import process_email

# email = {
#     "sender": "support@example.com",
#     "subject": "Verify your account",
#     # "subject": "",
#     "body": """
#         <p>Your account needs verification.</p>
#         <script>alert("Suspicious script")</script>
#         <a href="https://example.com">Verify Account</a>
#     """,
#     "links": ["https://example.com"],
#     "attachments": ["invoice.pdf"]
# }

# result = process_email(email)

# print(result)



# Feature Parser

from backend.feature_parser import extract_domain

# # url = "https://login.example.com/account"
# url = "https://www.paypal.co.de/login"

# result = extract_domain(url)

# print("Root domain:", result)




# function that collects all extracted email features.


from backend.input_sanitizer import process_email
from backend.feature_parser import parse_email_features


# email = {
#     "sender": "support@example.com",
#     "subject": "Verify your account",

#     "body": """
#     <p>Please verify your account.</p>

#     <a href="https://fake-login.com">
#         https://paypal.com
#     </a>

#     <a href="https://example.com/login">
#         Click here to login
#     </a>
#     """,

#     "attachments": [
#         "invoice.pdf",
#         "document.exe",
#         "archive.zip"
#     ]
# }


# # Step 1: Sanitize and process email

# processed = process_email(email)


# if processed["success"]:

#     # Step 2: Extract email features
#     features = parse_email_features(processed["data"])

#     print("\nEXTRACTED EMAIL FEATURES")
#     print("=======================")

#     print(features)

# else:
#     print("Error:", processed["error"])





# Extract anchor text and href


# from backend.feature_parser import extract_anchor_links

# email_html = """
# <p>Please verify your account.</p>

# <a href="https://fake-login.example">
#     https://paypal.com
# </a>

# <a href="https://example.com/login">
#     Click here to login
# </a>
# """




# result = extract_anchor_links(email_html)

# for link in result:
#     print("Anchor text:", link["anchor_text"])
#     print("Actual URL:", link["href"])
#     print("----------------------")



# Extract attachment file extensions

from backend.feature_parser import extract_file_extensions


# attachments = [
#     "invoice.pdf",
#     "document.exe",
#     "webpage.html",
#     "archive.zip",
#     "script.vbs",
#     "photo.jpg"
# ]

# results = extract_file_extensions(attachments)

# for item in results:
#     print(item)





# Risk Classifier.

from backend.risk_classifier import classify_risk


# test_scores = [0, 29, 30, 59, 60, 100]

# for score in test_scores:

#     result = classify_risk(score)

#     print(f"Score: {score} | Risk: {result}")




# pipeline
from backend.pipeline import analyze_email


# email = {
#     "sender": "support@example.com",
#     "subject": "Verify your account",

#     "body": """
#     <p>Please verify your account.</p>

#     <a href="https://fake-login.com">
#         https://paypal.com
#     </a>

#     <a href="https://example.com/login">
#         Click here to login
#     </a>
#     """,

#     "attachments": [
#         "invoice.pdf",
#         "document.exe",
#         "archive.zip"
#     ]
# }


# result = analyze_email(email)

# print("\nMAILSENTRY ANALYSIS RESULT")
# print("==========================")

# print(result)




# email = {
#     "sender": "support@example.com"
# }

# result = analyze_email(email)

# print(result)




# Raw email parser


# from backend.raw_email_parser import parse_raw_email

# email_text = """
# Hello,

# Thank you for applying for the position.
# We regret to inform you that your application was unsuccessful.

# Best regards,
# Amazon Jobs Team
# """

# result = parse_raw_email(email_text)

# print(result)


from backend.pipeline import analyze_email

# email = """
# Hello,

# Thank you for applying for the position.
# We regret to inform you that your application
# was unsuccessful.

# Best regards,
# Amazon Jobs Team
# """

# result = analyze_email(email)

# print(result)