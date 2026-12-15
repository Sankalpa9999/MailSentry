	# Apply the eight phishing detection rules
 
 
 
import re


# MailSentry scoring configuration

MAX_SCORE = 100
RAW_MAX_SCORE = 110


# Risk rule weights (Raju's M3 specification)

RULE_POINTS = {
    "RULE_01_CREDENTIAL_FINANCIAL": 25,
    "RULE_02_LOOKALIKE_DOMAIN": 20,
    "RULE_03_LINK_MISMATCH": 15,
    "RULE_04_URGENCY_PRESSURE": 15,
    "RULE_05_RISKY_ATTACHMENT": 15,
    "RULE_06_PHISHING_LEXICON": 10,
    "RULE_07_GENERIC_SALUTATION": 5,
    "RULE_08_GRAMMAR_TYPOS": 5
}



# Rule 1: Credential or Financial Solicitation +25

CREDENTIAL_FINANCIAL_KEYWORDS = [
    "password",
    "passcode",
    "mfa",
    "2fa",
    "otp",
    "one-time code",
    "login credentials",
    "sign-in credentials",
    "verify your password",
    "reset your password immediately",
    "enter your pin",
    "security token",
    "wire transfer",
    "bank account",
    "routing number",
    "iban",
    "swift code",
    "credit card",
    "cvv",
    "ssn",
    "social security",
    "payroll update",
    "direct deposit change",
    "gift card",
    "apple pay card",
    "invoice payment due"
]


def detect_credential_financial(text):
    text = (text or "").lower()

    matched_keywords = []

    for keyword in CREDENTIAL_FINANCIAL_KEYWORDS:

        if re.fullmatch(r"[a-z0-9]+", keyword) and len(keyword) <= 4:
            pattern = r"\b" + re.escape(keyword) + r"\b"
        else:
            pattern = re.escape(keyword)

        if re.search(pattern, text):
            matched_keywords.append(keyword)

    if matched_keywords:
        return {
            "rule_id": "RULE_01_CREDENTIAL_FINANCIAL",
            "rule_name": "Credential or Financial Solicitation",
            "points": RULE_POINTS["RULE_01_CREDENTIAL_FINANCIAL"],
            "triggered": True,
            "matched_keywords": matched_keywords,
            "explanation": (
                "Requests sensitive login credentials, MFA/OTP codes, "
                "or financial/payment details (+25 pts)."
            )
        }

    return {
        "rule_id": "RULE_01_CREDENTIAL_FINANCIAL",
        "rule_name": "Credential or Financial Solicitation",
        "points": 0,
        "triggered": False,
        "matched_keywords": [],
        "explanation": None
    }


# Rule 2: Suspicious / Lookalike Sender Domain +20

PROTECTED_DOMAINS = [
    "company.com",
    "microsoft.com",
    "office.com",
    "google.com",
    "paypal.com",
    "apple.com",
    "amazon.com",
    "dhl.com",
    "fedex.com"
]

HOMOGLYPH_SUBSTITUTIONS = {
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "@": "a",
    "rn": "m",
    "vv": "w"
}

SUSPICIOUS_TLDS = [
    ".xyz",
    ".top",
    ".click",
    ".gq",
    ".tk",
    ".ml",
    ".cf",
    ".work",
    ".zip"
]


def normalize_domain(domain):

    domain = domain.lower()

    for original, replacement in HOMOGLYPH_SUBSTITUTIONS.items():
        domain = domain.replace(original, replacement)

    return domain

def detect_lookalike_domain(sender):
    
    sender = (sender or "").lower().strip()

    if "@" not in sender:
        return {
            "rule_id": "RULE_02_LOOKALIKE_DOMAIN",
            "rule_name": "Suspicious / Lookalike Sender Domain",
            "points": 0,
            "triggered": False,
            "domain": None,
            "explanation": None
        }

    domain = sender.rsplit("@", 1)[1].strip()
    normalized_domain = normalize_domain(domain)

    suspicious = False

    for protected_domain in PROTECTED_DOMAINS:

        protected_name = protected_domain.rsplit(".", 1)[0]
        normalized_protected = normalize_domain(protected_name)
        # Check for a protected brand within the sender domain
        if normalized_protected in normalized_domain:

            # Exact trusted domains and their subdomains are legitimate
            if (
                domain == protected_domain
                or domain.endswith("." + protected_domain)
            ):
                continue

            suspicious = True
            break

    if suspicious:
        return {
            "rule_id": "RULE_02_LOOKALIKE_DOMAIN",
            "rule_name": "Suspicious / Lookalike Sender Domain",
            "points": RULE_POINTS["RULE_02_LOOKALIKE_DOMAIN"],
            "triggered": True,
            "domain": domain,
            "explanation": (
                f"Sender domain '{domain}' appears to impersonate "
                "or typosquat a trusted organization (+20 pts)."
            )
        }

    return {
        "rule_id": "RULE_02_LOOKALIKE_DOMAIN",
        "rule_name": "Suspicious / Lookalike Sender Domain",
        "points": 0,
        "triggered": False,
        "domain": domain,
        "explanation": None
    }


# Rule 3: Hyperlink Text / Destination Mismatch +15

from urllib.parse import urlparse

PROTECTED_BRAND_KEYWORDS = [
    "microsoft",
    "office 365",
    "google",
    "paypal",
    "apple",
    "amazon",
    "company",
    "hr portal",
    "payroll"
]

RAW_IP_URL_PATTERN = r"^https?://\d{1,3}(\.\d{1,3}){3}"

# Map each protected brand to its trusted domain
TRUSTED_BRAND_DOMAINS = {
    "microsoft": ["microsoft.com"],
    "office 365": ["office.com", "microsoft.com"],
    "google": ["google.com"],
    "paypal": ["paypal.com"],
    "apple": ["apple.com"],
    "amazon": ["amazon.com"],
    "company": ["company.com"],
    "hr portal": ["company.com"],
    "payroll": ["company.com"]
}


def detect_link_mismatch(links):

    for link in links:

        anchor = (link.get("anchor_text") or "").strip()
        href = (link.get("href") or "").strip()

        if not href:
            continue

        anchor_lower = anchor.lower()

        # Extract the actual destination domain
        try:
            parsed_url = urlparse(href)
            href_domain = (parsed_url.hostname or "").lower()
        except ValueError:
            continue

        if not href_domain:
            continue

        # Identify the protected brand in visible link text
        matched_brand = next(
            (
                brand for brand in PROTECTED_BRAND_KEYWORDS
                if brand in anchor_lower
            ),
            None
        )

        # Check whether the destination is a raw IP address
        raw_ip_match = bool(
            re.match(RAW_IP_URL_PATTERN, href, re.IGNORECASE)
        )

        mismatch = False

        # Compare the destination against the matching brand
        if matched_brand:

            trusted_domains = TRUSTED_BRAND_DOMAINS[matched_brand]

            domain_is_trusted = any(
                href_domain == trusted_domain
                or href_domain.endswith("." + trusted_domain)
                for trusted_domain in trusted_domains
            )

            if not domain_is_trusted:
                mismatch = True

        # Trigger the rule for a brand mismatch or raw IP destination
        if mismatch or raw_ip_match:

            return {
                "rule_id": "RULE_03_LINK_MISMATCH",
                "rule_name": "Hyperlink Text / Destination Mismatch",
                "points": RULE_POINTS["RULE_03_LINK_MISMATCH"],
                "triggered": True,
                "anchor": anchor,
                "href_domain": href_domain,
                "explanation": (
                    f"Visible link text displays '{anchor}', but the actual "
                    f"destination URL routes to '{href_domain}' (+15 pts)."
                )
            }

    return {
        "rule_id": "RULE_03_LINK_MISMATCH",
        "rule_name": "Hyperlink Text / Destination Mismatch",
        "points": 0,
        "triggered": False,
        "anchor": None,
        "href_domain": None,
        "explanation": None
    }


# Rule 4: Linguistic Urgency & Pressure   +15

URGENCY_KEYWORDS = [
    "within 2 hours",
    "within 12 hours",
    "within 24 hours",
    "within 48 hours",
    "immediate action required",
    "immediate verification",
    "account will be suspended",
    "account suspended",
    "account locked",
    "permanent suspension",
    "deactivation notice",
    "expires today",
    "final notice",
    "last warning",
    "act now",
    "failure to comply",
    "legal action",
    "disciplinary action",
    "urgent security notice"
]


def detect_urgency_pressure(text):

    text = text.lower()

    matched_keywords = [
        keyword
        for keyword in URGENCY_KEYWORDS
        if keyword in text
    ]

    if matched_keywords:

        return {
            "rule_id": "RULE_04_URGENCY_PRESSURE",
            "rule_name": "Linguistic Urgency & Pressure Tactics",
            "points": RULE_POINTS["RULE_04_URGENCY_PRESSURE"],
            "triggered": True,
            "matched_keywords": matched_keywords,
            "explanation": (
                "Uses artificial deadlines or threats of account "
                "suspension to pressure a rushed click (+15 pts)."
            )
        }

    return {
        "rule_id": "RULE_04_URGENCY_PRESSURE",
        "rule_name": "Linguistic Urgency & Pressure Tactics",
        "points": 0,
        "triggered": False,
        "matched_keywords": [],
        "explanation": None
    }


# Rule 5 +15


RISKY_ATTACHMENT_EXTENSIONS = [
    ".html", ".htm", ".exe", ".iso", ".vbs", ".zip",
    ".scr", ".bat", ".cmd", ".js", ".wsf", ".lnk", ".img"
]

DOUBLE_EXTENSION_PATTERN = (
    r"\.(pdf|doc|docx|xls|xlsx|jpg|png)"
    r"\.(exe|vbs|html|htm|zip|iso|scr|js)$"
)


def detect_risky_attachment(attachments):
    matched_files = []

    for attachment in attachments:

        # Handle dictionary format from feature_parser
        if isinstance(attachment, dict):
            filename = attachment.get("filename", "")

        # Handle normal string format
        elif isinstance(attachment, str):
            filename = attachment

        else:
            continue

        filename = filename.strip().lower()

        if not filename:
            continue

        extension = (
            "." + filename.rsplit(".", 1)[-1]
            if "." in filename else ""
        )

        is_risky = (
            extension in RISKY_ATTACHMENT_EXTENSIONS
            or re.search(
                DOUBLE_EXTENSION_PATTERN,
                filename,
                re.IGNORECASE
            ) is not None
        )

        if is_risky:
            matched_files.append(filename)

    if matched_files:
        return {
            "rule_id": "RULE_05_RISKY_ATTACHMENT",
            "rule_name": "High-Risk Attachment Extension",
            "points": RULE_POINTS["RULE_05_RISKY_ATTACHMENT"],
            "triggered": True,
            "matched_files": matched_files,
            "explanation": (
                "Contains high-risk attachment file extensions: "
                f"{', '.join(matched_files)} (+15 pts)."
            )
        }

    return {
        "rule_id": "RULE_05_RISKY_ATTACHMENT",
        "rule_name": "High-Risk Attachment Extension",
        "points": 0,
        "triggered": False,
        "matched_files": [],
        "explanation": None
    }
    
    
# Rule 6 +10
PHISHING_LEXICON_KEYWORDS = [
    "account verification",
    "unauthorized sign-in",
    "unusual sign-in activity",
    "unusual activity detected",
    "confirm your identity",
    "validate your account",
    "update your billing",
    "mailbox quota exceeded",
    "storage limit reached",
    "security alert: new login",
    "click here to restore access",
    "suspended due to suspicious activity",
    "verify your mailbox",
    "re-activate your account"
]


def detect_phishing_lexicon(text):
    text = text.lower()

    matched_keywords = [
        keyword for keyword in PHISHING_LEXICON_KEYWORDS
        if keyword in text
    ]

    if matched_keywords:
        return {
            "rule_id": "RULE_06_PHISHING_LEXICON",
            "rule_name": "Established Phishing Lexicon Phrases",
            "points": RULE_POINTS["RULE_06_PHISHING_LEXICON"],
            "triggered": True,
            "matched_keywords": matched_keywords,
            "explanation": (
                "Contains established phishing-related phrases "
                f"({', '.join(matched_keywords)}) (+10 pts)."
            )
        }

    return {
        "rule_id": "RULE_06_PHISHING_LEXICON",
        "rule_name": "Established Phishing Lexicon Phrases",
        "points": 0,
        "triggered": False,
        "matched_keywords": [],
        "explanation": None
    }
    
    
    
# Rule 7 +
GENERIC_SALUTATION_KEYWORDS = [
    "dear customer",
    "dear user",
    "dear valued customer",
    "valued member",
    "dear account holder",
    "dear client",
    "dear employee",
    "dear webmail user",
    "attention user",
    "dear sir/madam",
    "greetings user"
]


def detect_generic_salutation(text):
    text = text.lower()

    matched_keywords = [
        keyword for keyword in GENERIC_SALUTATION_KEYWORDS
        if keyword in text
    ]

    if matched_keywords:
        return {
            "rule_id": "RULE_07_GENERIC_SALUTATION",
            "rule_name": "Generic Impersonal Salutation",
            "points": RULE_POINTS["RULE_07_GENERIC_SALUTATION"],
            "triggered": True,
            "matched_keywords": matched_keywords,
            "explanation": (
                "Uses a generic or impersonal greeting instead of "
                f"addressing the recipient by name ({', '.join(matched_keywords)}) (+5 pts)."
            )
        }

    return {
        "rule_id": "RULE_07_GENERIC_SALUTATION",
        "rule_name": "Generic Impersonal Salutation",
        "points": 0,
        "triggered": False,
        "matched_keywords": [],
        "explanation": None
    }
    

# Rule 8 +5
GRAMMAR_TYPO_PATTERNS = [
    r"[!?]{3,}",
    r"\b(kindly do the needful|your account will suspended|"
    r"kindly verify your informations|dear costumer|pasword|"
    r"verfication|suspention|immediatly|recieve)\b",
    r"\s{2,}[a-z]"
]

MINIMUM_ALL_CAPS_WORDS = 3


def detect_grammar_typos(text):
    text = text or ""
    matched_patterns = []

    for pattern in GRAMMAR_TYPO_PATTERNS:
        flags = 0 if pattern == r"\s{2,}[a-z]" else re.IGNORECASE

        if re.search(pattern, text, flags):
            matched_patterns.append(pattern)

    all_caps_words = re.findall(r"\b[A-Z]{3,}\b", text)

    if len(all_caps_words) >= MINIMUM_ALL_CAPS_WORDS:
        matched_patterns.append("minimum_three_all_caps_words")

    if matched_patterns:
        return {
            "rule_id": "RULE_08_GRAMMAR_TYPOS",
            "rule_name": "Severe Grammatical & Typographical Anomalies",
            "points": RULE_POINTS["RULE_08_GRAMMAR_TYPOS"],
            "triggered": True,
            "matched_patterns": matched_patterns,
            "explanation": (
                "Contains unusual punctuation, spelling or grammar errors, "
                "or excessive capitalisation (+5 pts)."
            )
        }

    return {
        "rule_id": "RULE_08_GRAMMAR_TYPOS",
        "rule_name": "Severe Grammatical & Typographical Anomalies",
        "points": 0,
        "triggered": False,
        "matched_patterns": [],
        "explanation": None
    }
    
    
def calculate_risk_score(email_features):
    """
    Run all eight detection rules and calculate the final risk score.
    """

    # Combine subject and body for text-based detection
    email_text = " ".join([
        email_features.get("subject") or "",
        email_features.get("body") or ""
    ])

    # Run all eight detection rules
    rule_results = [
        detect_credential_financial(email_text),
        detect_lookalike_domain(email_features.get("sender")),
        detect_link_mismatch(email_features.get("links", [])),
        detect_urgency_pressure(email_text),
        detect_risky_attachment(email_features.get("attachments", [])),
        detect_phishing_lexicon(email_text),
        detect_generic_salutation(email_text),
        detect_grammar_typos(email_text)
    ]

    # Calculate raw score
    raw_score = sum(
        rule["points"]
        for rule in rule_results
        if rule["triggered"]
    )

    # Clamp final score to 100
    final_score = min(MAX_SCORE, raw_score)

    # Collect triggered rules
    triggered_rules = [
        rule for rule in rule_results
        if rule["triggered"]
    ]

    return {
        "raw_score": raw_score,
        "score": final_score,
        "triggered_rules": triggered_rules,
        "rules_checked": len(rule_results)
    }