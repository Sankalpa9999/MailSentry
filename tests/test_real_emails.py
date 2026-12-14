
import json
import unittest

from pathlib import Path
from backend.pipeline import analyze_email


# Locate the real email dataset
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATASET_PATH = PROJECT_ROOT / "data" / "real_email_samples.json"


# Expected extraction results for our current samples
EXPECTED_RESULTS = {
    "Indeed Job Alert": {
        "sender": "donotreply@jobalert.indeed.com",
        "subject": "lagerhelfer in Bedburg: Lagerhelfer (m/w/d) at Logistik PLUS e. K.",
        "date": "Thu 10 Dec, 21:24 (18 hours ago)",
        "attachments": []
    },

    "Amazon Application Rejection": {
        "sender": "noreply@jobs.amazon.com",
        "subject": "Application Status Warehouse Associate (m/f/d) – Duisburg",
        "date": "Wed 9 Dec, 14:44 (2 days ago)",
        "attachments": []
    },

    "Burgermeister Trial Shift Invitation": {
        "sender": "neev@burgermeister.com",
        "subject": "Re: Trial Shift Invite Burgermeister Mitarbeiter Küche & Kasse (m/w/d) / Team Member Kitchen & Service Düsseldorf - Vollzeit oder Teilzeit",
        "date": "9 December 2026 at 13:47",
        "attachments": [
            {
                "filename": "Applicant_Information_Introductory_Observation_EN_1.pdf",
                "extension": ".pdf",
                "is_risky": False
            }
        ]
    }
}


class TestRealEmails(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        with open(DATASET_PATH, "r", encoding="utf-8") as file:
            cls.emails = json.load(file)

    def test_all_emails_analyze_successfully(self):

        for email in self.emails:

            with self.subTest(email=email["name"]):

                result = analyze_email(email["raw_text"])

                self.assertTrue(
                    result["success"],
                    msg=result.get("error", "Analysis failed")
                )

                self.assertEqual(result["status"], "analysis_complete")

    def test_known_email_extractions(self):

        available_names = {email["name"] for email in self.emails}

        for name, expected in EXPECTED_RESULTS.items():

            with self.subTest(email=name):

                self.assertIn(name, available_names)

                email = next(
                    item for item in self.emails
                    if item["name"] == name
                )

                result = analyze_email(email["raw_text"])

                self.assertTrue(result["success"])

                features = result["data"]

                self.assertEqual(features["sender"], expected["sender"])
                self.assertEqual(features["subject"], expected["subject"])
                self.assertEqual(features["date"], expected["date"])
                self.assertEqual(features["attachments"], expected["attachments"])


    def test_real_emails_have_classified_links(self):

        valid_types = {
            "email_link",
            "email_interface",
            "image_resource",
            "tracking_or_unknown"
        }

        for email in self.emails:

            with self.subTest(email=email["name"]):

                result = analyze_email(email["raw_text"])

                self.assertTrue(result["success"])

                links = result["data"]["links"]

                for link in links:

                    self.assertIn("link_type", link)

                    self.assertIn(
                        link["link_type"],
                        valid_types
                    )



if __name__ == "__main__":
    unittest.main()
