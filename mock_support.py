"""Local mock Telegram support endpoint for controlled testing of response handling."""

import os
import uuid
from flask import Flask, Response, jsonify, request


def create_mock_app() -> Flask:
    mock = Flask(__name__)

    @mock.route("/support", methods=["GET", "POST"])
    def support_endpoint():
        scenario = (
            request.headers.get("X-Mock-Scenario")
            or request.args.get("scenario")
            or "accepted"
        ).strip().lower()

        if scenario == "accepted":
            ticket_id = f"MOCK-{uuid.uuid4().hex[:8].upper()}"
            return (
                jsonify(
                    {
                        "accepted": True,
                        "status": "accepted",
                        "ticket_id": ticket_id,
                        "message": f"Report accepted by mock support (Ticket: {ticket_id}).",
                    }
                ),
                200,
            )

        if scenario == "accepted_html":
            ticket_id = f"HTML-{uuid.uuid4().hex[:6].upper()}"
            html = (
                f"<html><body><h1>Thank you for your report</h1>"
                f"<p>Your report has been submitted. Ticket #{ticket_id}</p></body></html>"
            )
            return Response(html, status=200, mimetype="text/html")

        if scenario == "rejected_http200_form":
            html = (
                '<html><body><form action="/support" method="POST">'
                '<input type="hidden" name="csrf_token" value="new_token_123" />'
                '<textarea name="message"></textarea>'
                "</form></body></html>"
            )
            return Response(html, status=200, mimetype="text/html")

        if scenario == "rejected_http200_error":
            html = (
                "<html><body><div class='alert'>Validation failed: missing required verification.</div>"
                "</body></html>"
            )
            return Response(html, status=200, mimetype="text/html")

        if scenario == "rejected_http403":
            return (
                jsonify(
                    {
                        "accepted": False,
                        "status": "rejected",
                        "error": "Forbidden by mock support policy.",
                    }
                ),
                403,
            )

        if scenario == "rate_limited":
            resp = jsonify(
                {
                    "accepted": False,
                    "status": "rate_limited",
                    "message": "Too many requests from client.",
                }
            )
            resp.status_code = 429
            resp.headers["Retry-After"] = "60"
            return resp

        if scenario == "rate_limited_http200":
            html = "<html><body><p>Too many requests. Please try again later.</p></body></html>"
            return Response(html, status=200, mimetype="text/html")

        if scenario == "malformed_json":
            return Response('{"accepted": true, "ticket_id":', status=200, mimetype="application/json")

        if scenario == "malformed_empty":
            return Response("", status=200, mimetype="text/plain")

        if scenario == "unconfirmed_http200":
            return Response("<html><body><p>Telegram Support Center</p></body></html>", status=200, mimetype="text/html")

        return jsonify({"error": f"Unknown mock scenario: {scenario}"}), 400

    return mock


if __name__ == "__main__":
    port = int(os.environ.get("MOCK_SUPPORT_PORT", "9001"))
    create_mock_app().run(host="127.0.0.1", port=port, threaded=True)
