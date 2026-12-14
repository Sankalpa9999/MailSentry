	# Validate and sanitize email input
 
 
#  Input Sanitizer
 
import email


def clean_text(text):
    cleaned_text = text.strip()
    return cleaned_text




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

            if len(email["sender"]) > 254:
                return False, "sender exceeds the maximum length."

    # Subject and body are optional
# Subject and body are optional
    optional_fields = ["subject", "body"]

    for field in optional_fields:

        if field in email:

            if email[field] is not None and not isinstance(email[field], str):
                return False, f"{field} must be text."

    # Check maximum lengths
    limits = {
        "sender": 254,
        "subject": 500,
        "body": 20000
    }

    for field, limit in limits.items():
    
        if field in email and email[field] is not None:

            if len(email[field]) > limit:
                return False, f"{field} exceeds the maximum length."

    # Check optional links and attachments
    for field in ["links", "attachments"]:

        if field in email:

            if not isinstance(email[field], list):
                return False, f"{field} must be a list."

            if not all(isinstance(item, str) for item in email[field]):
                return False, f"Every item in {field} must be text."

    return True, "Email input is valid."




# HTML and script sanitization

from html.parser import HTMLParser
import re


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

    # Step 3: Sanitize email body
    result = sanitize_html(body)

    # Step 4: Prepare processed email
    processed_email = {
        "sender": clean_text(email.get("sender") or ""),
        "subject": clean_text(subject),

        # Preserve original email body
        "original_body": body,

        # Use extracted text for analysis
        "cleaned_body": result["cleaned_text"],

        # Record whether a script tag was found
        "script_detected": result["script_detected"],

        "links": email.get("links", []),
        "attachments": email.get("attachments", [])
    }

    return {
        "success": True,
        "data": processed_email
    }
