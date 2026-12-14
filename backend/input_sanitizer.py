
# Validate and sanitize email input

from html.parser import HTMLParser
import re


# Maximum input lengths
MAX_SENDER_LENGTH = 320
MAX_SUBJECT_LENGTH = 500
MAX_BODY_LENGTH = 25000
MAX_URL_LENGTH = 2048
MAX_ATTACHMENT_LENGTH = 255


# Clean text
def clean_text(text):
    return text.strip()


# Input validation
def validate_email(email):

    # Check whether input is a dictionary
    if not isinstance(email, dict):
        return False, "Email input must be a dictionary."

    # Sender is optional
    if "sender" in email:

        if email["sender"] is not None:

            if not isinstance(email["sender"], str):
                return False, "sender must be text."

            if len(email["sender"]) > MAX_SENDER_LENGTH:
                return False, "sender exceeds the maximum length."

    # Subject and body are optional
    optional_fields = ["subject", "body"]

    for field in optional_fields:

        if field in email:

            if email[field] is not None and not isinstance(email[field], str):
                return False, f"{field} must be text."

    # Check subject length
    if email.get("subject") is not None:

        if len(email["subject"]) > MAX_SUBJECT_LENGTH:
            return False, "subject exceeds the maximum length."

    # Check optional links and attachments
    for field in ["links", "attachments"]:

        if field in email:

            if not isinstance(email[field], list):
                return False, f"{field} must be a list."

            if not all(isinstance(item, str) for item in email[field]):
                return False, f"Every item in {field} must be text."

            # Check individual item lengths
            for item in email[field]:

                if field == "links" and len(item) > MAX_URL_LENGTH:
                    return False, "A URL exceeds the maximum length."

                if field == "attachments" and len(item) > MAX_ATTACHMENT_LENGTH:
                    return False, "An attachment filename exceeds the maximum length."

    return True, "Email input is valid."


# HTML and script sanitization
class EmailHTMLParser(HTMLParser):

    def __init__(self):
        super().__init__()
        self.text_parts = []
        self.script_detected = False
        self.ignored_tag = None

    def handle_starttag(self, tag, attrs):

        if tag == "script":
            self.script_detected = True
            self.ignored_tag = "script"

        elif tag == "style":
            self.ignored_tag = "style"

    def handle_endtag(self, tag):

        if tag == self.ignored_tag:
            self.ignored_tag = None

    def handle_data(self, data):

        if self.ignored_tag is None:
            self.text_parts.append(data)


def sanitize_html(body):

    parser = EmailHTMLParser()

    parser.feed(body)
    parser.close()

    # Combine extracted text
    cleaned_text = " ".join(parser.text_parts)

    # Remove unnecessary spaces
    cleaned_text = re.sub(r"\s+", " ", cleaned_text).strip()

    return {
        "cleaned_text": cleaned_text,
        "script_detected": parser.script_detected
    }


# Combine validation and sanitization
def process_email(email):

    # Step 1: Validate input
    is_valid, message = validate_email(email)

    if not is_valid:
        return {
            "success": False,
            "error": message
        }

    # Step 2: Get optional subject and body
    subject = email.get("subject") or ""
    body = email.get("body") or ""

    # Step 3: Check body length and truncate if necessary
    sanitization_warnings = []

    if len(body) > MAX_BODY_LENGTH:
        body_for_analysis = body[:MAX_BODY_LENGTH]

        sanitization_warnings.append(
            f"Email body was truncated to {MAX_BODY_LENGTH} characters."
        )

    else:
        body_for_analysis = body

    # Step 4: Sanitize the body used for analysis
    result = sanitize_html(body_for_analysis)

    # Step 5: Prepare processed email
    processed_email = {
        "sender": clean_text(email.get("sender") or ""),
        "subject": clean_text(subject),

        # Preserve the complete original body
        "original_body": body,

        # Use the limited, extracted text for analysis
        "cleaned_body": result["cleaned_text"],

        # Record whether a script tag was found
        "script_detected": result["script_detected"],

        # Record input warnings for later display
        "sanitization_warnings": sanitization_warnings,

        # Record whether the body was truncated
        "body_truncated": len(body) > MAX_BODY_LENGTH,

        "links": email.get("links", []),
        "attachments": email.get("attachments", [])
    }

    return {
        "success": True,
        "data": processed_email
    }
