
from app import app
import unittest

from training import load_training_emails, evaluate_answers


class TestTraining(unittest.TestCase):

    def setUp(self):

        self.emails = load_training_emails()

        self.correct_answers = {
            "answer_1": "phishing",
            "answer_2": "legitimate",
            "answer_3": "phishing",
            "answer_4": "legitimate",
            "answer_5": "phishing"
        }

    # Test 1: Dataset loading
    def test_dataset_loading(self):

        self.assertEqual(len(self.emails), 5)

    # Test 2: Dataset structure
    def test_dataset_structure(self):

        required_fields = [
            "id",
            "sender",
            "subject",
            "body",
            "is_phishing",
            "explanation",
            "difficulty"
        ]

        for email in self.emails:

            for field in required_fields:

                self.assertIn(field, email)

            self.assertIsInstance(
                email["is_phishing"], bool
            )

    # Test 3: All correct answers
    def test_all_correct(self):

        result = evaluate_answers(
            self.emails,
            self.correct_answers
        )

        self.assertEqual(result["score"], 5)
        self.assertEqual(result["total"], 5)

    # Test 4: One incorrect answer
    def test_one_incorrect(self):

        answers = self.correct_answers.copy()

        answers["answer_1"] = "legitimate"

        result = evaluate_answers(
            self.emails, answers
        )

        self.assertEqual(result["score"], 4)

    # Test 5: All incorrect answers
    def test_all_incorrect(self):

        answers = {
            key: (
                "legitimate"
                if value == "phishing"
                else "phishing"
            )
            for key, value in self.correct_answers.items()
        }

        result = evaluate_answers(
            self.emails, answers
        )

        self.assertEqual(result["score"], 0)

    # Test 6: Invalid answer
    def test_invalid_answer(self):

        answers = self.correct_answers.copy()

        answers["answer_1"] = "hacked"

        with self.assertRaises(ValueError):

            evaluate_answers(self.emails, answers)

    # Test 7: Missing answer
    def test_missing_answer(self):

        answers = self.correct_answers.copy()

        del answers["answer_1"]

        with self.assertRaises(ValueError):

            evaluate_answers(self.emails, answers)

    # Test 8: Individual result details
    def test_result_details(self):

        result = evaluate_answers(
            self.emails,
            self.correct_answers
        )

        self.assertEqual(len(result["results"]), 5)

        for item in result["results"]:

            self.assertTrue(item["is_correct"])
            self.assertTrue(item["explanation"])


class TestTrainingRoutes(unittest.TestCase):

    def setUp(self):

        app.config["TESTING"] = True

        self.client = app.test_client()

        self.answers = {
            "answer_1": "phishing",
            "answer_2": "legitimate",
            "answer_3": "phishing",
            "answer_4": "legitimate",
            "answer_5": "phishing"
        }

    # Test 9: Training page loads
    def test_training_page(self):

        response = self.client.get("/training")

        self.assertEqual(response.status_code, 200)

        self.assertIn(
            b"Submit Answers", response.data
        )

    # Test 10: Valid submission
    def test_valid_submission(self):

        response = self.client.post(
            "/training",
            data=self.answers
        )

        self.assertEqual(response.status_code, 200)

        self.assertIn(
            b"100%", response.data
        )

    # Test 11: Invalid submission
    def test_invalid_submission(self):

        answers = self.answers.copy()

        answers["answer_1"] = "hacked"

        response = self.client.post(
            "/training",
            data=answers
        )

        self.assertEqual(response.status_code, 400)

    # Test 12: Missing submission
    def test_missing_submission(self):

        response = self.client.post(
            "/training",
            data={}
        )

        self.assertEqual(response.status_code, 400)

    # Test 13: Dashboard accessibility
    def test_dashboard(self):

        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)

    # Test 14: Analyzer accessibility
    def test_analyzer_page(self):

        response = self.client.get("/analyze")

        self.assertEqual(response.status_code, 200)

if __name__ == "__main__":

    unittest.main()
