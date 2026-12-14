
# Test your backend functions

import email
import unittest
from unittest import result

from backend.risk_classifier import classify_risk

from backend.feature_parser import (
    extract_domain,
    extract_anchor_links,
    extract_file_extensions,
    parse_email_features
)

from backend.input_sanitizer import (
    validate_email,
    sanitize_html,
    process_email
)

from backend.pipeline import analyze_email


# Risk Classifier tests

class TestRiskClassifier(unittest.TestCase):

    def test_low_risk(self):
        self.assertEqual(classify_risk(0), "Low")
        self.assertEqual(classify_risk(29), "Low")

    def test_medium_risk(self):
        self.assertEqual(classify_risk(30), "Medium")
        self.assertEqual(classify_risk(59), "Medium")

    def test_high_risk(self):
        self.assertEqual(classify_risk(60), "High")
        self.assertEqual(classify_risk(100), "High")

    def test_invalid_score(self):
        with self.assertRaises(ValueError):
            classify_risk(-1)

        with self.assertRaises(ValueError):
            classify_risk(101)

        with self.assertRaises(ValueError):
            classify_risk("60")

        with self.assertRaises(ValueError):
            classify_risk(True)





# Feature Parser tests

class TestFeatureParser(unittest.TestCase):

    def test_extract_domain(self):
        result = extract_domain(
            "https://login.example.com/account"
        )
        self.assertEqual(result, "example.com")

    def test_extract_anchor_links(self):
        html = """
        <a href="https://fake-login.com">
            https://paypal.com
        </a>
        <a href="https://example.com">
            Click here
        </a>
        """

        result = extract_anchor_links(html)

        self.assertEqual(len(result), 2)
        self.assertEqual(
            result[0]["anchor_text"],
            "https://paypal.com"
        )
        self.assertEqual(
            result[0]["href"],
            "https://fake-login.com"
        )

    def test_extract_file_extensions(self):
        attachments = [
            "invoice.pdf",
            "document.exe",
            "archive.zip"
        ]

        result = extract_file_extensions(attachments)

        self.assertEqual(result[0]["extension"], ".pdf")
        self.assertFalse(result[0]["is_risky"])

        self.assertEqual(result[1]["extension"], ".exe")
        self.assertTrue(result[1]["is_risky"])

        self.assertEqual(result[2]["extension"], ".zip")
        self.assertTrue(result[2]["is_risky"])

    def test_parse_email_features(self):
        
        email = {
            "sender": "support@example.com",
            "subject": "Verify account",
            "original_body": """
                <a href="https://fake-login.com">
                    https://paypal.com
                </a>
            """,
            "attachments": ["invoice.pdf"]
        }

        result = parse_email_features(email)

        self.assertEqual(result["sender"], "support@example.com")
        self.assertEqual(result["subject"], "Verify account")

        # Both URLs should be extracted
        self.assertEqual(len(result["links"]), 2)

        # Actual hyperlink destination
        self.assertEqual(
            result["links"][0]["domain"],
            "fake-login.com"
        )

        # Visible URL text
        self.assertEqual(
            result["links"][1]["domain"],
            "paypal.com"
        )

        self.assertEqual(
            result["attachments"][0]["extension"],
            ".pdf"
        )


    def test_extract_domain_accepts_http_and_https(self):
    
        self.assertEqual(
            extract_domain("https://www.example.com/login"),
            "example.com"
        )

        self.assertEqual(
            extract_domain("http://mail.example.com"),
            "example.com"
        )

    def test_extract_domain_rejects_invalid_urls(self):
    
        invalid_urls = [
            "javascript:alert(1)",
            "data:text/html,test",
            "example.com",
            "",
            None,
            "https://localhost"
        ]

        for url in invalid_urls:

            with self.subTest(url=url):
                self.assertIsNone(extract_domain(url))

    def test_extract_domain_handles_malformed_ipv6(self):

        result = extract_domain("https://[invalid-ipv6")

        self.assertIsNone(result)

    def test_extract_domain_rejects_invalid_ports(self):
    
        invalid_urls = [
            "https://example.com:invalid",
            "https://example.com:99999"
        ]

        for url in invalid_urls:

            with self.subTest(url=url):
                self.assertIsNone(extract_domain(url))
	
    def test_extract_domain_accepts_valid_ports(self):
    
        self.assertEqual(
            extract_domain("https://example.com:443"),
            "example.com"
        )

        self.assertEqual(
            extract_domain("http://mail.example.com:8080"),
            "example.com"
        )

    def test_extract_domain_rejects_embedded_credentials(self):
    
        suspicious_urls = [
            "https://paypal.com@fake-login.com/account",
            "https://user:password@example.com"
        ]

        for url in suspicious_urls:

            with self.subTest(url=url):
                self.assertIsNone(extract_domain(url))

    def test_extract_domain_with_query_and_fragment(self):
    
        self.assertEqual(
            extract_domain("https://example.com/login?user=123"),
            "example.com"
        )

        self.assertEqual(
            extract_domain("https://example.com/account#security"),
            "example.com"
        )

    def test_parse_email_features_with_separate_links(self):
    
        email = {
            "sender": "support@example.com",
            "subject": "Verify account",
            "original_body": "",
            "links": [
                "https://fake-login.com",
                "https://example.com/login"
            ],
            "attachments": []
        }

        result = parse_email_features(email)

        self.assertEqual(len(result["links"]), 2)

        self.assertEqual(
            result["links"][0]["href"],
            "https://fake-login.com"
        )

        self.assertEqual(
            result["links"][0]["domain"],
            "fake-login.com"
        )

        self.assertEqual(
            result["links"][1]["domain"],
            "example.com"
        )

    def test_parse_email_features_with_both_link_sources(self):
    
        email = {
            "sender": "support@example.com",
            "subject": "Account verification",
            "original_body": """
                <a href="https://paypal.com/login">
                    Click here
                </a>
            """,
            "links": [
                "https://fake-login.com"
            ],
            "attachments": []
        }

        result = parse_email_features(email)

        self.assertEqual(len(result["links"]), 2)

        self.assertEqual(
            result["links"][0]["domain"],
            "paypal.com"
        )

        self.assertEqual(
            result["links"][1]["domain"],
            "fake-login.com"
        )

    def test_parse_email_features_removes_duplicate_links(self):
    
        email = {
            "sender": "support@example.com",
            "subject": "Verify account",
            "original_body": """
                <a href="https://example.com/login">
                    Login
                </a>
            """,
            "links": [
                "https://example.com/login",
                "https://fake-login.com"
            ],
            "attachments": []
        }

        result = parse_email_features(email)

        self.assertEqual(len(result["links"]), 2)

        self.assertEqual(
            result["links"][0]["href"],
            "https://example.com/login"
        )

        self.assertEqual(
            result["links"][1]["href"],
            "https://fake-login.com"
        )
        
    def test_parse_email_features_with_both_link_sources(self):
            email = {
                "sender": "support@example.com",
                "subject": "Account verification",
                "original_body": """
                    <a href="https://paypal.com/login">
                        Click here
                    </a>
                """,
                "links": [
                    "https://fake-login.com"
                ],
                "attachments": []
            }
            
            result = parse_email_features(email)

            self.assertEqual(len(result["links"]), 2)

            self.assertEqual(
                result["links"][0]["domain"],
                "paypal.com"
            )
            
            self.assertEqual(
                result["links"][1]["domain"],
                "fake-login.com"
            )

    def test_parse_email_features_ignores_invalid_link_entries(self):
    
        email = {
            "sender": "support@example.com",
            "subject": "Verify account",
            "original_body": "",
            "links": [
                "https://example.com",
                "",
                "   ",
                None,
                123,
                "https://fake-login.com"
            ],
            "attachments": []
        }

        result = parse_email_features(email)

        self.assertEqual(len(result["links"]), 2)

        self.assertEqual(
            [link["href"] for link in result["links"]],
            ["https://example.com", "https://fake-login.com"]
        )

    def test_parse_email_features_without_sender_or_subject(self):
    
        email = {
            "original_body": "Hello, this is a test email."
        }

        result = parse_email_features(email)

        self.assertEqual(result["sender"], "")
        self.assertEqual(result["subject"], "")
        self.assertEqual(result["links"], [])
        self.assertEqual(result["attachments"], [])

    def test_extract_plain_text_urls(self):
    
        from backend.feature_parser import extract_plain_text_urls

        text = """
        Please verify your account:
        https://example.com/verify

        Visit http://google.com for more information.
        """

        result = extract_plain_text_urls(text)

        self.assertEqual(
            result,
            [
                "https://example.com/verify",
                "http://google.com"
            ]
        )


    def test_classify_gmail_interface_url(self):

        from backend.feature_parser import classify_link_type

        result = classify_link_type(
            "https://mail.google.com/mail/u/0/#inbox"
        )

        self.assertEqual(result, "email_interface")


    def test_classify_image_resource_url(self):

        from backend.feature_parser import classify_link_type

        result = classify_link_type(
            "https://example.com/images/logo.png"
        )

        self.assertEqual(result, "image_resource")


    def test_classify_tracking_url(self):

        from backend.feature_parser import classify_link_type

        result = classify_link_type(
            "https://example.com/track?id=123"
        )

        self.assertEqual(result, "tracking_or_unknown")


    def test_classify_normal_email_url(self):

        from backend.feature_parser import classify_link_type

        result = classify_link_type(
            "https://amazon.com/jobs"
        )

        self.assertEqual(result, "email_link")


    def test_classify_click_here_login_url(self):

        from backend.feature_parser import classify_link_type

        result = classify_link_type(
            "https://example.com/click-here-to-login"
        )

        self.assertEqual(result, "email_link")


    def test_classify_url_with_utm_parameter(self):

        from backend.feature_parser import classify_link_type

        result = classify_link_type(
            "https://example.com/jobs?utm_source=email"
        )

        self.assertEqual(result, "tracking_or_unknown")



# TestRawEmailParser

class TestRawEmailParser(unittest.TestCase):

    def test_extract_sender(self):
        
        from backend.raw_email_parser import extract_sender

        text = """
        Indeed <donotreply@jobalert.indeed.com> Unsubscribe
        Thu 10 Dec, 21:24
        """

        result = extract_sender(text)

        self.assertEqual(
            result,
            "donotreply@jobalert.indeed.com"
        )

    def test_extract_sender_amazon(self):
        
        from backend.raw_email_parser import extract_sender

        text = """
        Amazon Staffing noreply@jobs.amazon.com

        Wed 9 Dec, 14:44 (2 days ago)
        """

        result = extract_sender(text)

        self.assertEqual(
            result,
            "noreply@jobs.amazon.com"
        )

# Add a test for a forwarded email
    def test_extract_sender_with_footer_email(self):
        
        from backend.raw_email_parser import extract_sender

        text = """
        Indeed <donotreply@jobalert.indeed.com> Unsubscribe

        Hello,

        Please contact support@example.com.

        Regards,
        Indeed Team
        """

        result = extract_sender(text)

        self.assertEqual(
            result,
            "donotreply@jobalert.indeed.com"
        )

    def test_extract_subject(self):
        
        
        from backend.raw_email_parser import extract_subject
        
        raw_text = """
        From: sender@example.com
        Subject: Application Status - Warehouse Associate

        Hello,
        Thank you for applying.
        """

        result = extract_subject(raw_text)

        self.assertEqual(
            result,
            "Application Status - Warehouse Associate"
        )

    def test_extract_date(self):
        
        from backend.raw_email_parser import extract_date

        raw_text = """
        From: sender@example.com
        Subject: Application Status
        Date: Thu, 10 Dec 2026 21:24:00 +0100

        Hello,
        Thank you for applying.
        """

        result = extract_date(raw_text)

        self.assertEqual(
            result,
            "Thu, 10 Dec 2026 21:24:00 +0100"
        )

    def test_extract_gmail_date_indeed(self):
        
        from backend.raw_email_parser import extract_date

        raw_text = """
        Inbox
        Thu 10 Dec, 21:24 (18 hours ago)
        """

        result = extract_date(raw_text)

        self.assertEqual(
            result,
            "Thu 10 Dec, 21:24 (18 hours ago)"
        )


    def test_extract_gmail_date_amazon(self):

        from backend.raw_email_parser import extract_date

        raw_text = """
        Inbox
        Wed 9 Dec, 14:44 (2 days ago)
        """

        result = extract_date(raw_text)

        self.assertEqual(
            result,
            "Wed 9 Dec, 14:44 (2 days ago)"
        )


    def extract_email_warnings(raw_text):

        warnings = []

        warning_phrases = [
            "why is this message in spam?",
            "you have blocked",
            "this message was identified as spam",
            "report as not spam",
            "blocked sender"
        ]

        lines = raw_text.splitlines()

        for index, line in enumerate(lines):

            cleaned_line = line.strip()

            if not cleaned_line:
                continue

            lower_line = cleaned_line.lower()

            for phrase in warning_phrases:

                if phrase in lower_line:

                    warning = lower_line

                    # Include the explanation after Gmail's spam warning
                    if phrase == "why is this message in spam?":

                        if index + 1 < len(lines):

                            next_line = lines[index + 1].strip()

                            if next_line.lower().startswith(
                                "this message is similar to messages"
                            ):
                                warning += " " + next_line.lower()

                    if warning not in warnings:
                        warnings.append(warning)

                    break

        return warnings


    def test_extract_email_warnings_preserves_context(self):

        from backend.raw_email_parser import extract_email_warnings

        raw_text = """
        Why is this message in spam?
        This message is similar to messages that were identified as spam in the past.
        Report as not spam
        """

        result = extract_email_warnings(raw_text)

        self.assertEqual(
        result[0],
            "why is this message in spam? this message is similar to messages that were identified as spam in the past."
        )

    def test_extract_attachment_filenames(self):
        
        from backend.raw_email_parser import extract_attachment_filenames

        raw_text = """
        Hello,

        Please find the document attached.

        Applicant_Information_Introductory_Observation_EN_1.pdf
        (54 KB)
        """

        result = extract_attachment_filenames(raw_text)

        self.assertIn(
            "Applicant_Information_Introductory_Observation_EN_1.pdf",
            result
        )

    def test_extract_attachment_filenames_with_short_size(self):
        
        from backend.raw_email_parser import extract_attachment_filenames

        raw_text = """
        Applicant_Information_Introductory_Observation_EN_1.pdf
        (54K)
        """

        result = extract_attachment_filenames(raw_text)

        self.assertEqual(
            result,
            ["Applicant_Information_Introductory_Observation_EN_1.pdf"]
        )

    def test_detect_input_format(self):
        
        from backend.raw_email_parser import detect_input_format

        gmail_text = """
        Search mail
        Inbox
        Why is this message in spam?
        """

        forwarded_text = """
        ---------- Forwarded message ---------
        From: sender@example.com
        Subject: Important information
        """

        body_text = """
        Hello,
        Thank you for applying for the position.
        """

        self.assertEqual(
            detect_input_format(gmail_text),
            "gmail_view"
        )

        self.assertEqual(
            detect_input_format(forwarded_text),
            "forwarded_email"
        )

        self.assertEqual(
            detect_input_format(body_text),
            "body_only"
        )

    def test_extract_subject_from_gmail(self):

        from backend.raw_email_parser import extract_subject

        indeed_text = """
        Using Gmail with screen readers
        2 of 2,383
        lagerhelfer in Bedburg: Lagerhelfer (m/w/d) at Logistik PLUS e. K.
        Inbox

        Indeed <donotreply@jobalert.indeed.com> Unsubscribe
        """

        amazon_text = """
        Using Gmail with screen readers
        39 of 12,672

        Application Status Warehouse Associate (m/f/d) – Duisburg

        Inbox

        Amazon Staffing noreply@jobs.amazon.com
        """

        self.assertEqual(
            extract_subject(indeed_text),
            "lagerhelfer in Bedburg: Lagerhelfer (m/w/d) at Logistik PLUS e. K."
        )

        self.assertEqual(
            extract_subject(amazon_text),
            "Application Status Warehouse Associate (m/f/d) – Duisburg"
        )

    def test_parse_raw_email_rejects_non_string_input(self):

        from backend.raw_email_parser import parse_raw_email

        with self.assertRaises(TypeError):
            parse_raw_email(None)

        with self.assertRaises(TypeError):
            parse_raw_email(123)

    def test_parse_raw_email_rejects_empty_input(self):

        from backend.raw_email_parser import parse_raw_email

        with self.assertRaises(ValueError):
            parse_raw_email("")

        with self.assertRaises(ValueError):
            parse_raw_email("   ")


    def test_extract_sender_returns_none_when_missing(self):

        from backend.raw_email_parser import extract_sender

        result = extract_sender("Hello, your application was received.")

        self.assertIsNone(result)


    def test_extract_subject_returns_none_when_missing(self):

        from backend.raw_email_parser import extract_subject

        result = extract_subject("Hello, your application was received.")

        self.assertIsNone(result)


    def test_extract_date_returns_none_when_missing(self):

        from backend.raw_email_parser import extract_date

        result = extract_date("Hello, your application was received.")

        self.assertIsNone(result)


    def test_detect_forwarded_email(self):

        from backend.raw_email_parser import detect_input_format

        email = """
        ---------- Forwarded message ---------
        From: sender@example.com
        Subject: Important information

        Please review this message.
        """

        result = detect_input_format(email)

        self.assertEqual(result, "forwarded_email")

    def test_detect_forwarded_email_inside_gmail(self):
        
            from backend.raw_email_parser import detect_input_format

            email = """
            Search mail
            In: inbox

            ---------- Forwarded message ---------
            From: sender@example.com
            Subject: Important information

            Please review this message.
            """

            result = detect_input_format(email)

            self.assertEqual(result, "gmail_view")








# Input Sanitizer tests

class TestInputSanitizer(unittest.TestCase):

    def test_valid_email(self):
        email = {
            "sender": "support@example.com",
            "subject": "Verify account",
            "body": "Please verify your account."
        }

        result, message = validate_email(email)

        self.assertTrue(result)

    def test_invalid_input_type(self):
        result, message = validate_email(
            "not an email dictionary"
        )

        self.assertFalse(result)

    def test_missing_sender(self):
        email = {
            "subject": "Hello",
            "body": "Test email"
        }

        result, message = validate_email(email)

        self.assertTrue(result)


    def test_empty_sender(self):
        email = {
            "sender": "",
            "subject": "Hello",
            "body": "Test email"
        }

        result, message = validate_email(email)

        self.assertTrue(result)


    def test_empty_subject(self):
        email = {
            "sender": "test@example.com",
            "subject": "",
            "body": "Hello"
        }

        result, message = validate_email(email)

        self.assertTrue(result)

    def test_empty_body(self):
        email = {
            "sender": "test@example.com",
            "subject": "Hello",
            "body": ""
        }

        result, message = validate_email(email)

        self.assertTrue(result)

    def test_missing_subject_and_body(self):
        email = {
            "sender": "test@example.com"
        }

        result, message = validate_email(email)

        self.assertTrue(result)

    def test_script_detection(self):
        html = """
        <p>Hello user</p>
        <script>alert('test')</script>
        """

        result = sanitize_html(html)

        self.assertTrue(result["script_detected"])
        self.assertIn("Hello user", result["cleaned_text"])

    def test_process_email(self):
        email = {
            "sender": "support@example.com",
            "subject": "Verify account",
            "body": "<p>Hello user</p>"
        }

        result = process_email(email)

        self.assertTrue(result["success"])
        self.assertEqual(
            result["data"]["sender"],
            "support@example.com"
        )
        self.assertIn(
            "Hello user",
            result["data"]["cleaned_body"]
        )

    def test_process_email_without_subject_or_body(self):
        email = {
            "sender": "support@example.com"
        }

        result = process_email(email)

        self.assertTrue(result["success"])
        self.assertEqual(result["data"]["subject"], "")
        self.assertEqual(result["data"]["original_body"], "")


    def test_process_email_without_sender(self):
        email = {
        "subject": "Hello",
        "body": "This is a body-only email."
        }

        result = process_email(email)

        self.assertTrue(result["success"])
        self.assertEqual(result["data"]["sender"], "")


# Pipeline tests

class TestPipeline(unittest.TestCase):

    def test_valid_email(self):
        email = {
            "sender": "support@example.com",
            "subject": "Verify account",
            "body": "<p>Hello user</p>",
            "attachments": ["invoice.pdf"]
        }

        result = analyze_email(email)

        self.assertTrue(result["success"])
        self.assertEqual(result["status"], "analysis_complete")

    def test_invalid_email(self):
        email = 12345

        result = analyze_email(email)

        self.assertFalse(result["success"])
        self.assertIn("error", result)

    def test_email_without_attachments(self):
        email = {
            "sender": "support@example.com",
            "subject": "Hello",
            "body": "<p>Welcome</p>"
        }

        result = analyze_email(email)

        self.assertTrue(result["success"])
        self.assertEqual(result["data"]["attachments"], [])

    def test_email_without_links(self):
        email = {
            "sender": "support@example.com",
            "subject": "Hello",
            "body": "<p>This email has no links.</p>",
            "attachments": []
        }

        result = analyze_email(email)

        self.assertTrue(result["success"])
        self.assertEqual(result["data"]["links"], [])

    def test_email_with_missing_subject_and_body(self):
        email = {
            "sender": "support@example.com"
        }

        result = analyze_email(email)

        self.assertTrue(result["success"])
        self.assertEqual(result["data"]["subject"], "")


    def test_insufficient_evidence(self):

        email = {
            "sender": "support@example.com"
        }

        result = analyze_email(email)

        self.assertTrue(result["success"])
        self.assertEqual(
            result["evidence_status"],
            "insufficient_data"
        )

    def test_sufficient_evidence(self):

        email = {
            "sender": "support@example.com",
            "subject": "Meeting reminder"
        }

        result = analyze_email(email)

        self.assertTrue(result["success"])
        self.assertEqual(
            result["evidence_status"],
            "sufficient_data"
        )


    def test_email_with_only_attachment(self):

        email = {
            "sender": "support@example.com",
            "attachments": ["invoice.exe"]
        }

        result = analyze_email(email)

        self.assertTrue(result["success"])
        self.assertEqual(
            result["evidence_status"],
            "sufficient_data"
        )

    def test_email_with_only_link(self):

        email = {
            "sender": "support@example.com",
            "links": ["https://example.com"]
        }

        result = analyze_email(email)

        self.assertTrue(result["success"])
        self.assertEqual(
            result["evidence_status"],
            "sufficient_data"
        )

    def test_body_only_email_without_sender(self):
    
        email = {
            "body": """
            Hello,

            Thank you for applying for the position.
            We regret to inform you that your application
            was unsuccessful.

            Best regards,
            Amazon Jobs Team
            """
        }

        result = analyze_email(email)

        self.assertTrue(result["success"])
        self.assertEqual(result["status"], "analysis_complete")
        self.assertEqual(result["evidence_status"], "sufficient_data")
        self.assertEqual(result["data"]["sender"], "")

    def test_raw_text_email_without_sender(self): 
    
        email = """
        Hello,

        Thank you for applying for the position.
        We regret to inform you that your application
        was unsuccessful.

        Best regards,
        Amazon Jobs Team
        """

        result = analyze_email(email)

        self.assertTrue(result["success"])
        self.assertEqual(result["status"], "analysis_complete")
        self.assertEqual(result["evidence_status"], "sufficient_data")
        self.assertEqual(result["data"]["sender"], "")


    def test_raw_email_metadata_is_preserved(self):

        from backend.pipeline import analyze_email

        raw_text = """
        Search mail
        From: Indeed <donotreply@jobalert.indeed.com>
        Subject: Lagerhelfer Job Alert
        Date: Thu, 10 Dec 2026 21:24:00 +0100

        Why is this message in spam?
        Hello, here is your job alert.
        """

        result = analyze_email(raw_text)

        self.assertTrue(result["success"])

        data = result["data"]

        self.assertEqual(
            data["sender"],
            "donotreply@jobalert.indeed.com"
        )

        self.assertEqual(
            data["subject"],
            "Lagerhelfer Job Alert"
        )

        self.assertEqual(
            data["date"],
            "Thu, 10 Dec 2026 21:24:00 +0100"
        )

        self.assertIn(
            "why is this message in spam?",
            data["email_warnings"]
        )

        self.assertEqual(data["input_format"], "gmail_view")

        self.assertEqual(data["raw_text"], raw_text)
