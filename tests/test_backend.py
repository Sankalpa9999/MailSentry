
# Test your backend functions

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
        self.assertEqual(len(result["links"]), 1)

        self.assertEqual(
            result["links"][0]["domain"],
            "fake-login.com"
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

        self.assertFalse(result)
        self.assertIn("sender", message)

    def test_empty_sender(self):
        email = {
            "sender": "",
            "subject": "Hello",
            "body": "Test email"
        }

        result, message = validate_email(email)

        self.assertFalse(result)
        self.assertIn("sender", message)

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
        self.assertEqual(result["status"], "scoring_pending")

    def test_invalid_email(self):
        email = {
            "sender": "",
            "subject": "Hello",
            "body": "Hello user"
        }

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
