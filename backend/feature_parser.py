	# Extract domains, links and file extensions
 
 
import os
import tldextract

from urllib.parse import urlparse


def extract_domain(url):
    
    # Step 1: Check input type
    if not isinstance(url, str):
        return None

    # Step 2: Remove unnecessary spaces
    url = url.strip()

    if not url:
        return None

    # Step 3: Parse the URL safely
    try:
        parsed_url = urlparse(url)
        hostname = parsed_url.hostname

    except ValueError:
        return None

    # Step 4: Allow only HTTP and HTTPS
    if parsed_url.scheme.lower() not in ["http", "https"]:
        return None

    # Step 5: Validate the port
    try:
        port = parsed_url.port
    except ValueError:
        return None

    # Step 6: Check whether hostname exists
    if not hostname:
        return None

    # Step 7: Reject URLs containing embedded credentials
    if parsed_url.username or parsed_url.password:
        return None

    # Step 8: Extract root domain
    extracted = tldextract.TLDExtract(
        suffix_list_urls=()
    )(hostname)

    if not extracted.domain or not extracted.suffix:
        return None

    root_domain = extracted.top_domain_under_public_suffix

    return root_domain




# Extract anchor text and href

# This is useful because a phishing email may display a trusted-looking URL while directing the user somewhere else.

# Our job is to extract both values. Raju's detection rules will determine how suspicious the mismatch is.

from html.parser import HTMLParser
from urllib.parse import urlparse


class AnchorLinkParser(HTMLParser):

    def __init__(self):
        super().__init__()
        self.links = []
        self.current_link = None

    def handle_starttag(self, tag, attrs):

        if tag == "a":
            attributes = dict(attrs)

            self.current_link = {
                "anchor_text": "",
                "href": attributes.get("href", "")
            }

    def handle_data(self, data):

        if self.current_link is not None:
            self.current_link["anchor_text"] += data

    def handle_endtag(self, tag):

        if tag == "a" and self.current_link is not None:

            self.current_link["anchor_text"] = (
                self.current_link["anchor_text"].strip()
            )

            self.links.append(self.current_link)
            self.current_link = None


def extract_anchor_links(html_content):

    parser = AnchorLinkParser()

    parser.feed(html_content)
    parser.close()

    return parser.links



# Extract attachment file extensions

# Extensions identified as risky in our project
RISKY_EXTENSIONS = {
    ".exe",
    ".html",
    ".htm",
    ".iso",
    ".vbs",
    ".zip"
}


def extract_file_extensions(attachments):

    results = []

    for filename in attachments:

        # Extract the file extension
        extension = os.path.splitext(filename)[1].lower()

        # Check whether the extension is in our risky list
        is_risky = extension in RISKY_EXTENSIONS

        results.append({
            "filename": filename,
            "extension": extension,
            "is_risky": is_risky
        })

    return results




# function that collects all extracted email features.

def parse_email_features(email):
    
    # Extract HTML links from the original email body
    anchor_links = extract_anchor_links(email["original_body"])

    # Extract root domains from actual link destinations
    for link in anchor_links:
        link["domain"] = extract_domain(link["href"])

    # Extract attachment information
    attachments = extract_file_extensions(
        email.get("attachments", [])
    )

    # Return all extracted features
    return {
        "sender": email["sender"],
        "subject": email["subject"],
        "links": anchor_links,
        "attachments": attachments
    }



# Raju's finalized domain-mismatch rules