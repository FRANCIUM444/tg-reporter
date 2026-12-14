import gc
import json
import os
import tempfile
import threading
import unittest
from werkzeug.serving import make_server

from api.app import create_app, evaluate_support_response
from mock_support import create_mock_app


class ResponseEvaluationUnitTests(unittest.TestCase):
    """Direct unit tests proving HTTP 200 is never blindly treated as accepted."""

    def test_accepted_json_requires_confirmation_and_ticket(self):
        outcome, _, ticket = evaluate_support_response(
            200,
            json.dumps({"accepted": True, "status": "accepted", "ticket_id": "TCK-100"}),
            "application/json",
        )
        self.assertEqual(outcome, "confirmed")
        self.assertEqual(ticket, "TCK-100")

    def test_http_200_json_without_ticket_is_unconfirmed(self):
        outcome, _, ticket = evaluate_support_response(
            200,
            json.dumps({"status": "ok"}),
            "application/json",
        )
        self.assertEqual(outcome, "unconfirmed")
        self.assertIsNone(ticket)

    def test_http_200_rerendered_form_is_rejected(self):
        html = '<form action="/support"><input name="csrf_token" value="abc"></form>'
        outcome, _, _ = evaluate_support_response(200, html, "text/html")
        self.assertEqual(outcome, "rejected")

    def test_http_200_empty_and_malformed_json_are_malformed(self):
        outcome_empty, _, _ = evaluate_support_response(200, "   ", "text/html")
        outcome_bad_json, _, _ = evaluate_support_response(200, '{"accepted": true', "application/json")
        self.assertEqual(outcome_empty, "malformed")
        self.assertEqual(outcome_bad_json, "malformed")

    def test_rate_limited_429_and_soft_200(self):
        o1, _, _ = evaluate_support_response(429, '{"error":"rate_limit"}', "application/json")
        o2, _, _ = evaluate_support_response(200, "<p>Too many requests. Try again later.</p>", "text/html")
        self.assertEqual(o1, "rate_limited")
        self.assertEqual(o2, "rate_limited")


class EndToEndMockSupportTests(unittest.TestCase):
    """Full end-to-end integration tests against the local mock support endpoint."""

    @classmethod
    def setUpClass(cls):
        cls.mock_srv = make_server("127.0.0.1", 0, create_mock_app(), threaded=True)
        cls.mock_port = cls.mock_srv.server_port
        cls.mock_thread = threading.Thread(target=cls.mock_srv.serve_forever, daemon=True)
        cls.mock_thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.mock_srv.shutdown()
        cls.mock_srv.server_close()

    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "test.db")
        self._saved_env = {
            k: os.environ.get(k)
            for k in (
                "SUPPORT_ENDPOINT_URL",
                "REPORT_COOLDOWN_SECONDS",
                "DEDUP_WINDOW_SECONDS",
                "OPERATOR_API_KEY",
                "TELEGRAM_BOT_TOKEN",
                "TELEGRAM_MOD_CHAT_ID",
                "REPORT_WEBHOOK_URL",
            )
        }
        os.environ["SUPPORT_ENDPOINT_URL"] = f"http://127.0.0.1:{self.mock_port}/support"
        os.environ["REPORT_COOLDOWN_SECONDS"] = "0"
        os.environ["DEDUP_WINDOW_SECONDS"] = "3600"
        os.environ["OPERATOR_API_KEY"] = ""
        os.environ["TELEGRAM_BOT_TOKEN"] = ""
        os.environ["TELEGRAM_MOD_CHAT_ID"] = ""
        os.environ["REPORT_WEBHOOK_URL"] = ""

        self.app = create_app(db_path=self.db_path)
        self.client = self.app.test_client()

    def tearDown(self):
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        gc.collect()
        self.tmp_dir.cleanup()

    def _payload(self, suffix="1"):
        return {
            "target": f"@target_user_{suffix}",
            "category": "scam_phishing",
            "reporter_email": f"operator{suffix}@example.com",
            "reporter_name": "QA Tester",
            "details": f"Controlled mock scenario test payload number {suffix}.",
            "authorized": True,
        }

    def test_accepted_json_and_html_increment_confirmed_count(self):
        r1 = self.client.post(
            "/api/reports/submit",
            json=self._payload("a1"),
            headers={"X-Mock-Scenario": "accepted"},
        )
        self.assertEqual(r1.status_code, 201)
        d1 = r1.get_json()
        self.assertEqual(d1["status"], "confirmed")
        self.assertTrue(d1["confirmed"])
        self.assertTrue(d1["report"]["external_ticket_id"].startswith("MOCK-"))

        r2 = self.client.post(
            "/api/reports/submit",
            json=self._payload("a2"),
            headers={"X-Mock-Scenario": "accepted_html"},
        )
        self.assertEqual(r2.status_code, 201)
        self.assertTrue(r2.get_json()["confirmed"])

        stats = self.client.get("/api/status").get_json()["data"]
        self.assertEqual(stats["confirmed_count"], 2)
        self.assertEqual(stats["success_count"], 2)
        self.assertEqual(stats["error_count"], 0)

    def test_false_positive_http_200_scenarios_never_report_success(self):
        false_positive_scenarios = [
            ("rejected_http200_form", 422, "rejected"),
            ("rejected_http200_error", 422, "rejected"),
            ("rejected_http403", 422, "rejected"),
            ("rate_limited", 429, "rate_limited"),
            ("rate_limited_http200", 429, "rate_limited"),
            ("malformed_json", 502, "malformed"),
            ("malformed_empty", 502, "malformed"),
            ("unconfirmed_http200", 502, "unconfirmed"),
        ]

        for idx, (scenario, expected_http, expected_outcome) in enumerate(false_positive_scenarios, start=1):
            resp = self.client.post(
                "/api/reports/submit",
                json=self._payload(f"fp{idx}"),
                headers={"X-Mock-Scenario": scenario},
            )
            self.assertEqual(resp.status_code, expected_http, f"{scenario} status mismatch: {resp.data}")
            body = resp.get_json()
            self.assertEqual(body["status"], "unconfirmed", scenario)
            self.assertFalse(body["confirmed"], scenario)
            self.assertEqual(body["outcome"], expected_outcome, scenario)

        stats = self.client.get("/api/status").get_json()["data"]
        self.assertEqual(stats["confirmed_count"], 0)
        self.assertEqual(stats["success_count"], 0)
        self.assertEqual(stats["error_count"], len(false_positive_scenarios))
        # Ensure zero CONFIRMED or SUCCESS entries exist in logs
        for entry in stats["recent_logs"]:
            self.assertNotEqual(entry["level"], "CONFIRMED")
            self.assertNotEqual(entry["level"], "SUCCESS")
            self.assertFalse(entry["log"].startswith("CONFIRMED:"))
            self.assertFalse(entry["log"].startswith("SUCCESS:"))

    def test_unconfigured_endpoint_records_unconfirmed_draft(self):
        os.environ["SUPPORT_ENDPOINT_URL"] = ""
        resp = self.client.post("/api/reports/submit", json=self._payload("draft"))
        self.assertEqual(resp.status_code, 201)
        body = resp.get_json()
        self.assertEqual(body["status"], "unconfirmed")
        self.assertEqual(body["outcome"], "draft_prepared")
        self.assertFalse(body["confirmed"])

        stats = self.client.get("/api/status").get_json()["data"]
        self.assertEqual(stats["confirmed_count"], 0)
        self.assertEqual(stats["unconfirmed_count"], 1)

    def test_duplicate_submission_blocked_without_inflating_counters(self):
        payload = self._payload("dup")
        first = self.client.post(
            "/api/reports/submit",
            json=payload,
            headers={"X-Mock-Scenario": "accepted"},
        )
        self.assertEqual(first.status_code, 201)

        second = self.client.post(
            "/api/reports/submit",
            json=payload,
            headers={"X-Mock-Scenario": "accepted"},
        )
        self.assertEqual(second.status_code, 409)
        self.assertEqual(second.get_json()["outcome"], "duplicate_rejected")

        stats = self.client.get("/api/status").get_json()["data"]
        self.assertEqual(stats["confirmed_count"], 1)
        self.assertEqual(stats["rejected_count"], 1)
        self.assertEqual(len(self.client.get("/api/reports").get_json()["reports"]), 1)

    def test_rate_limit_cooldown_operator_key_and_legacy_disabled(self):
        os.environ["REPORT_COOLDOWN_SECONDS"] = "30"
        os.environ["OPERATOR_API_KEY"] = "secret-test-key"

        unauth = self.client.post("/api/reports/submit", json=self._payload("k1"))
        self.assertEqual(unauth.status_code, 401)

        ok = self.client.post(
            "/api/reports/submit",
            json=self._payload("k2"),
            headers={"X-Operator-Key": "secret-test-key", "X-Mock-Scenario": "accepted"},
        )
        self.assertEqual(ok.status_code, 201)

        cooldown = self.client.post(
            "/api/reports/submit",
            json=self._payload("k3"),
            headers={"X-Operator-Key": "secret-test-key", "X-Mock-Scenario": "accepted"},
        )
        self.assertEqual(cooldown.status_code, 429)

        legacy = self.client.get("/?command=/start&link=someone")
        self.assertEqual(legacy.status_code, 410)

    def test_dashboard_and_health_endpoints(self):
        dash = self.client.get("/")
        self.assertEqual(dash.status_code, 200)
        self.assertIn(b"FRANCIUMXD", dash.data)
        self.assertIn(b"btwgod.t.me", dash.data)
        self.assertIn(b"@pyShiva", dash.data)
        dash.close()

        health = self.client.get("/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.get_json()["status"], "ok")


if __name__ == "__main__":
    unittest.main(verbosity=2)
