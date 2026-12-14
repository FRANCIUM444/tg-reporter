import hmac
import json
import logging
import os
import re
import sqlite3
import sys
import time
import uuid
from collections import deque
from contextlib import closing
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlparse

import requests
from dotenv import load_dotenv
from flask import Flask, Response, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

# Load local .env if present (Render injects environment variables natively)
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(BASE_DIR, ".env"))

# =========================================================
# Logging Configuration
# =========================================================
LOG_LEVEL_NAME = os.environ.get("LOG_LEVEL", "INFO").upper()
LOG_LEVEL = getattr(logging, LOG_LEVEL_NAME, logging.INFO)

logging.basicConfig(
    level=LOG_LEVEL,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stdout,
    force=True,
)
logger = logging.getLogger("franciumxd.reporter")

# =========================================================
# Configuration from Environment Variables
# =========================================================
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
TELEGRAM_MOD_CHAT_ID = os.environ.get("TELEGRAM_MOD_CHAT_ID", "").strip()
REPORT_WEBHOOK_URL = os.environ.get("REPORT_WEBHOOK_URL", "").strip()
OPERATOR_API_KEY = os.environ.get("OPERATOR_API_KEY", "").strip()


def _parse_int_env(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
        return max(minimum, value)
    except ValueError:
        logger.warning("Invalid integer for %s=%r; using default %d", name, raw, default)
        return default


REPORT_COOLDOWN_SECONDS = _parse_int_env("REPORT_COOLDOWN_SECONDS", 30, minimum=0)
MAX_REPORTS_PER_HOUR = _parse_int_env("MAX_REPORTS_PER_HOUR", 20, minimum=1)
REQUEST_TIMEOUT_SECONDS = _parse_int_env("REQUEST_TIMEOUT_SECONDS", 10, minimum=2)

DEFAULT_DB_PATH = os.path.join(BASE_DIR, "data", "reports.db")
REPORT_DB_PATH = os.environ.get("REPORT_DB_PATH", DEFAULT_DB_PATH).strip() or DEFAULT_DB_PATH

REPORT_CATEGORIES: Dict[str, str] = {
    "spam": "Unsolicited Spam or Bulk Messaging",
    "scam_phishing": "Scam, Fraud, or Phishing",
    "impersonation": "Account or Brand Impersonation",
    "harassment": "Harassment or Targeted Abuse",
    "malware": "Malicious Links or Malware Distribution",
    "copyright": "Copyright or Intellectual Property Infringement",
    "other": "Other Terms of Service Violation",
}

USERNAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,31}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


# =========================================================
# Audit Persistence & Live Stream State
# =========================================================
class ReportAuditStore:
    """Thread-safe SQLite audit ledger paired with an in-memory SSE event buffer."""

    def __init__(self, db_path: str):
        self.lock = Lock()
        self.start_time = time.time()
        self.last_target = ""
        self.submitted_count = 0
        self.rejected_count = 0
        self.logs: deque = deque(maxlen=300)
        self.log_seq = 0
        self.ip_timestamps: Dict[str, deque] = {}
        self.db_path = self._init_db(db_path)
        self._load_counts_from_db()

    def _init_db(self, db_path: str) -> str:
        try:
            parent = os.path.dirname(db_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with closing(sqlite3.connect(db_path)) as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS reports (
                        id TEXT PRIMARY KEY,
                        created_at TEXT NOT NULL,
                        target TEXT NOT NULL,
                        category TEXT NOT NULL,
                        details TEXT NOT NULL,
                        evidence_url TEXT,
                        reporter_name TEXT,
                        reporter_email TEXT NOT NULL,
                        authorized INTEGER NOT NULL,
                        dispatch_status TEXT NOT NULL,
                        dispatch_summary TEXT NOT NULL,
                        client_ip TEXT
                    )
                    """
                )
                conn.commit()
            logger.info("Audit SQLite database ready at %s", db_path)
            return db_path
        except Exception as exc:
            logger.warning("Failed to open SQLite DB at %s (%s); using in-memory DB", db_path, exc)
            return ":memory:"

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _load_counts_from_db(self) -> None:
        if self.db_path == ":memory:":
            return
        try:
            with closing(self._connect()) as conn:
                row = conn.execute("SELECT COUNT(*) AS cnt FROM reports").fetchone()
                latest = conn.execute(
                    "SELECT target FROM reports ORDER BY created_at DESC LIMIT 1"
                ).fetchone()
                if row:
                    self.submitted_count = int(row["cnt"])
                if latest:
                    self.last_target = str(latest["target"])
        except sqlite3.Error as exc:
            logger.warning("Could not load historical report counts: %s", exc)

    def add_log(self, level: str, message: str) -> None:
        with self.lock:
            self.log_seq += 1
            entry = {
                "id": self.log_seq,
                "timestamp": time.time(),
                "level": level,
                "log": f"{level}: {message}",
            }
            self.logs.append(entry)

    def inc_rejected(self, reason: str) -> None:
        with self.lock:
            self.rejected_count += 1
        self.add_log("ERROR", reason)

    def check_rate_limit(self, client_ip: str) -> Tuple[bool, int]:
        """Enforce per-IP cooldown and hourly submission limits."""
        now = time.time()
        with self.lock:
            history = self.ip_timestamps.setdefault(client_ip, deque())
            while history and (now - history[0]) > 3600:
                history.popleft()

            if history and REPORT_COOLDOWN_SECONDS > 0:
                elapsed = now - history[-1]
                if elapsed < REPORT_COOLDOWN_SECONDS:
                    retry_after = int(REPORT_COOLDOWN_SECONDS - elapsed) + 1
                    return False, retry_after

            if len(history) >= MAX_REPORTS_PER_HOUR:
                retry_after = int(3600 - (now - history[0])) + 1
                return False, max(1, retry_after)

            return True, 0

    def record_submission_timestamp(self, client_ip: str) -> None:
        now = time.time()
        with self.lock:
            history = self.ip_timestamps.setdefault(client_ip, deque())
            history.append(now)

    def save_report(self, record: Dict[str, Any]) -> None:
        with self.lock:
            self.submitted_count += 1
            self.last_target = record["target"]

        if self.db_path != ":memory:":
            try:
                with closing(self._connect()) as conn:
                    conn.execute(
                        """
                        INSERT INTO reports (
                            id, created_at, target, category, details,
                            evidence_url, reporter_name, reporter_email,
                            authorized, dispatch_status, dispatch_summary, client_ip
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            record["id"],
                            record["created_at"],
                            record["target"],
                            record["category"],
                            record["details"],
                            record["evidence_url"],
                            record["reporter_name"],
                            record["reporter_email"],
                            1 if record["authorized"] else 0,
                            record["dispatch_status"],
                            record["dispatch_summary"],
                            record["client_ip"],
                        ),
                    )
                    conn.commit()
            except sqlite3.Error as exc:
                logger.error("Failed to persist report %s: %s", record["id"], exc)

        self.add_log(
            "SUCCESS",
            f"Authorized report {record['id']} recorded for @{record['target']} "
            f"[{record['category']}] ({record['dispatch_status']})",
        )

    def list_reports(self, limit: int = 25) -> List[Dict[str, Any]]:
        if self.db_path == ":memory:":
            return []
        try:
            with closing(self._connect()) as conn:
                rows = conn.execute(
                    """
                    SELECT id, created_at, target, category, details, evidence_url,
                           reporter_name, reporter_email, authorized,
                           dispatch_status, dispatch_summary
                    FROM reports
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
                return [
                    {
                        "id": r["id"],
                        "created_at": r["created_at"],
                        "target": r["target"],
                        "category": r["category"],
                        "category_label": REPORT_CATEGORIES.get(r["category"], r["category"]),
                        "details": r["details"],
                        "evidence_url": r["evidence_url"],
                        "reporter_name": r["reporter_name"],
                        "reporter_email": _mask_email(r["reporter_email"]),
                        "authorized": bool(r["authorized"]),
                        "dispatch_status": r["dispatch_status"],
                        "dispatch_summary": r["dispatch_summary"],
                    }
                    for r in rows
                ]
        except sqlite3.Error as exc:
            logger.error("Failed to query historical reports: %s", exc)
            return []

    def get_stats(self, since_id: int = 0) -> Dict[str, Any]:
        with self.lock:
            return {
                "mode": "user-authorized",
                "target": self.last_target,
                "success_count": self.submitted_count,
                "error_count": self.rejected_count,
                "uptime_seconds": int(time.time() - self.start_time),
                "log_seq": self.log_seq,
                "recent_logs": [entry for entry in self.logs if entry["id"] > since_id],
            }


# =========================================================
# Validation & Official Report Formatting Helpers
# =========================================================
def _mask_email(email: str) -> str:
    if "@" not in email:
        return "***"
    local, domain = email.split("@", 1)
    if len(local) <= 2:
        masked = local[0] + "*"
    else:
        masked = local[0] + "*" * (len(local) - 2) + local[-1]
    return f"{masked}@{domain}"


def normalize_telegram_target(raw_target: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """
    Normalize a single Telegram username or t.me link.
    Returns (username, normalized_tme_url, error_message).
    """
    cleaned = (raw_target or "").strip()
    if not cleaned:
        return None, None, "Target Telegram username or t.me link is required."

    if any(sep in cleaned for sep in (",", ";", "\n", " ")):
        return None, None, "Only a single authorized target may be submitted per report."

    candidate = cleaned
    if "://" not in candidate and candidate.lower().startswith(("t.me/", "telegram.me/")):
        candidate = "https://" + candidate

    if candidate.startswith(("http://", "https://")):
        parsed = urlparse(candidate)
        host = parsed.netloc.lower()
        if host not in ("t.me", "www.t.me", "telegram.me", "www.telegram.me"):
            return None, None, "Target URL must belong to t.me or telegram.me."
        parts = [p for p in parsed.path.split("/") if p]
        if not parts:
            return None, None, "Target URL does not contain a Telegram username."
        if parts[0].lower() == "s" and len(parts) >= 2:
            username = parts[1].lstrip("@")
        elif parts[0].startswith("+") or parts[0].lower() == "joinchat":
            return None, None, "Please provide a public @username or t.me/username target."
        else:
            username = parts[0].lstrip("@")
    else:
        username = cleaned.lstrip("@")

    if not USERNAME_RE.match(username):
        return (
            None,
            None,
            "Invalid Telegram username. Expected 4-32 characters starting with a letter (letters, digits, underscores).",
        )

    return username, f"https://t.me/{username}", None


def validate_report_payload(payload: Dict[str, Any], require_auth: bool) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Validate incoming report JSON payload."""
    if not isinstance(payload, dict):
        return None, "Request body must be a JSON object."

    username, target_url, err = normalize_telegram_target(str(payload.get("target", "")))
    if err or not username or not target_url:
        return None, err or "Invalid target."

    category = str(payload.get("category", "")).strip().lower()
    if category not in REPORT_CATEGORIES:
        return None, f"Invalid category. Choose one of: {', '.join(REPORT_CATEGORIES.keys())}."

    details = str(payload.get("details", "")).strip()
    if len(details) < 15:
        return None, "Please provide at least 15 characters describing the issue and evidence."
    if len(details) > 1500:
        return None, "Report details must not exceed 1500 characters."

    evidence_url = str(payload.get("evidence_url", "")).strip()
    if evidence_url:
        parsed_ev = urlparse(evidence_url)
        if parsed_ev.scheme not in ("http", "https") or not parsed_ev.netloc:
            return None, "Evidence URL must be a valid http(s) URL."
        if len(evidence_url) > 500:
            return None, "Evidence URL is too long."

    reporter_name = str(payload.get("reporter_name", "")).strip()[:100]
    reporter_email = str(payload.get("reporter_email", "")).strip()
    if not EMAIL_RE.match(reporter_email):
        return None, "A valid authorizing reporter email address is required."

    authorized = payload.get("authorized") is True
    if require_auth and not authorized:
        return (
            None,
            "Explicit user authorization is required. Please confirm the authorization checkbox before submitting.",
        )

    return {
        "target": username,
        "target_url": target_url,
        "category": category,
        "category_label": REPORT_CATEGORIES[category],
        "details": details,
        "evidence_url": evidence_url,
        "reporter_name": reporter_name or "Authorized Operator",
        "reporter_email": reporter_email,
        "authorized": authorized,
    }, None


def build_official_report_package(validated: Dict[str, Any], report_id: str) -> Dict[str, Any]:
    """Build a structured, transparent report package for official Telegram channels."""
    subject = f"Abuse Report [{validated['category_label']}] - @{validated['target']} ({report_id})"
    body_lines = [
        f"Report Reference: {report_id}",
        f"Reported Target: @{validated['target']} ({validated['target_url']})",
        f"Category: {validated['category_label']}",
        f"Reporter: {validated['reporter_name']} <{validated['reporter_email']}>",
    ]
    if validated["evidence_url"]:
        body_lines.append(f"Evidence Link: {validated['evidence_url']}")
    body_lines.extend(["", "Issue Description:", validated["details"]])
    formatted_text = "\n".join(body_lines)

    mailto_url = (
        f"mailto:abuse@telegram.org?subject={quote(subject)}&body={quote(formatted_text)}"
    )
    return {
        "subject": subject,
        "formatted_text": formatted_text,
        "telegram_support_url": "https://telegram.org/support",
        "abuse_mailto_url": mailto_url,
        "in_app_steps": (
            f"Open {validated['target_url']} in Telegram -> Menu -> Report -> "
            f"select '{validated['category_label']}' and attach the summary above."
        ),
    }


def dispatch_authorized_report(
    validated: Dict[str, Any],
    report_id: str,
    created_at: str,
) -> Tuple[str, str]:
    """
    Forward the user-authorized report through configured official integrations
    (Telegram Bot API moderation chat or authorized HTTPS webhook).
    """
    deliveries: List[str] = []
    errors: List[str] = []

    if TELEGRAM_BOT_TOKEN and TELEGRAM_MOD_CHAT_ID:
        api_url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
        msg_lines = [
            "FranciumXD — User-Authorized Report Logged",
            f"ID: {report_id}",
            f"Timestamp: {created_at}",
            f"Target: @{validated['target']} ({validated['target_url']})",
            f"Category: {validated['category_label']}",
            f"Reporter: {validated['reporter_name']} ({validated['reporter_email']})",
        ]
        if validated["evidence_url"]:
            msg_lines.append(f"Evidence: {validated['evidence_url']}")
        msg_lines.append(f"Summary: {validated['details']}")

        try:
            resp = requests.post(
                api_url,
                json={
                    "chat_id": TELEGRAM_MOD_CHAT_ID,
                    "text": "\n".join(msg_lines),
                    "disable_web_page_preview": True,
                },
                timeout=REQUEST_TIMEOUT_SECONDS,
            )
            if resp.ok and resp.json().get("ok"):
                deliveries.append("telegram_bot")
                logger.info("Report %s forwarded to Telegram moderation chat", report_id)
            else:
                errors.append(f"telegram_bot(HTTP {resp.status_code})")
                logger.warning(
                    "Telegram Bot API returned HTTP %s for report %s",
                    resp.status_code,
                    report_id,
                )
        except requests.RequestException as exc:
            errors.append("telegram_bot(request_error)")
            logger.warning("Telegram Bot dispatch failed for %s: %s", report_id, exc)

    if REPORT_WEBHOOK_URL:
        webhook_payload = {
            "event": "user_authorized_report",
            "service": "franciumxd",
            "report_id": report_id,
            "created_at": created_at,
            "target": validated["target"],
            "target_url": validated["target_url"],
            "category": validated["category"],
            "category_label": validated["category_label"],
            "details": validated["details"],
            "evidence_url": validated["evidence_url"],
            "reporter_name": validated["reporter_name"],
            "reporter_email": validated["reporter_email"],
            "authorized": True,
        }
        try:
            resp = requests.post(
                REPORT_WEBHOOK_URL,
                json=webhook_payload,
                timeout=REQUEST_TIMEOUT_SECONDS,
            )
            if resp.ok:
                deliveries.append("webhook")
                logger.info("Report %s forwarded to authorized webhook", report_id)
            else:
                errors.append(f"webhook(HTTP {resp.status_code})")
                logger.warning(
                    "Webhook returned HTTP %s for report %s",
                    resp.status_code,
                    report_id,
                )
        except requests.RequestException as exc:
            errors.append("webhook(request_error)")
            logger.warning("Webhook dispatch failed for %s: %s", report_id, exc)

    if deliveries and not errors:
        return "dispatched", f"Forwarded via {', '.join(deliveries)}."
    if deliveries and errors:
        return "partial_dispatch", f"Forwarded via {', '.join(deliveries)}; failed: {', '.join(errors)}."
    if errors:
        return "recorded_dispatch_failed", (
            f"Saved to audit log; external dispatch failed ({', '.join(errors)}). "
            "Official Telegram submission package prepared below."
        )
    return "recorded_ready", (
        "Authorized report recorded in audit log. Use the prepared official Telegram "
        "Support link or mailto action below to complete submission."
    )


def _get_client_ip() -> str:
    return request.remote_addr or "unknown"


def _check_operator_auth(payload: Optional[Dict[str, Any]] = None) -> bool:
    if not OPERATOR_API_KEY:
        return True
    provided = request.headers.get("X-Operator-Key", "").strip()
    if not provided and isinstance(payload, dict):
        provided = str(payload.get("operator_key", "")).strip()
    if not provided:
        return False
    return hmac.compare_digest(provided, OPERATOR_API_KEY)


# =========================================================
# Flask Application Factory
# =========================================================
def create_app(db_path: Optional[str] = None) -> Flask:
    application = Flask(__name__)
    application.wsgi_app = ProxyFix(application.wsgi_app, x_for=1, x_proto=1, x_host=1)

    store = ReportAuditStore(db_path or REPORT_DB_PATH)
    application.config["AUDIT_STORE"] = store
    store.add_log(
        "INFO",
        "FranciumXD Authorized Reporting service initialized (single-target user-authorized workflow).",
    )

    @application.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        return response

    @application.errorhandler(HTTPException)
    def handle_http_exception(exc: HTTPException):
        if request.path.startswith("/api/") or request.args.get("command"):
            return (
                jsonify(
                    {
                        "status": "error",
                        "error": exc.name,
                        "message": exc.description,
                    }
                ),
                exc.code,
            )
        return exc

    @application.errorhandler(Exception)
    def handle_unexpected_exception(exc: Exception):
        logger.exception("Unhandled error on %s %s", request.method, request.path)
        return (
            jsonify(
                {
                    "status": "error",
                    "error": "Internal Server Error",
                    "message": "An unexpected server error occurred.",
                }
            ),
            500,
        )

    @application.route("/health", methods=["GET"])
    def health_check():
        stats = store.get_stats()
        return jsonify(
            {
                "status": "ok",
                "service": "franciumxd-authorized-reporter",
                "uptime_seconds": stats["uptime_seconds"],
                "integrations": {
                    "telegram_bot_configured": bool(TELEGRAM_BOT_TOKEN and TELEGRAM_MOD_CHAT_ID),
                    "webhook_configured": bool(REPORT_WEBHOOK_URL),
                    "operator_key_required": bool(OPERATOR_API_KEY),
                },
            }
        )

    @application.route("/api/config", methods=["GET"])
    def public_config():
        return jsonify(
            {
                "status": "success",
                "categories": [
                    {"id": key, "label": label} for key, label in REPORT_CATEGORIES.items()
                ],
                "cooldown_seconds": REPORT_COOLDOWN_SECONDS,
                "max_reports_per_hour": MAX_REPORTS_PER_HOUR,
                "operator_key_required": bool(OPERATOR_API_KEY),
                "integrations": {
                    "telegram_bot_configured": bool(TELEGRAM_BOT_TOKEN and TELEGRAM_MOD_CHAT_ID),
                    "webhook_configured": bool(REPORT_WEBHOOK_URL),
                },
            }
        )

    @application.route("/api/status", methods=["GET"])
    def api_status():
        since_raw = request.args.get("since_id", "0")
        try:
            since_id = max(0, int(since_raw))
        except ValueError:
            return jsonify({"status": "error", "message": "Invalid since_id parameter"}), 400
        return jsonify({"status": "success", "data": store.get_stats(since_id=since_id)})

    @application.route("/api/reports", methods=["GET"])
    def list_reports():
        limit_raw = request.args.get("limit", "25")
        try:
            limit = min(100, max(1, int(limit_raw)))
        except ValueError:
            return jsonify({"status": "error", "message": "Invalid limit parameter"}), 400
        return jsonify({"status": "success", "reports": store.list_reports(limit=limit)})

    @application.route("/api/reports/preview", methods=["POST"])
    def preview_report():
        payload = request.get_json(silent=True)
        if payload is None:
            return jsonify({"status": "error", "message": "Expected JSON request body."}), 400

        validated, err = validate_report_payload(payload, require_auth=False)
        if err or not validated:
            return jsonify({"status": "error", "message": err}), 400

        preview_id = "PREVIEW"
        package = build_official_report_package(validated, preview_id)
        return jsonify(
            {
                "status": "success",
                "validated": {
                    "target": validated["target"],
                    "target_url": validated["target_url"],
                    "category": validated["category"],
                    "category_label": validated["category_label"],
                    "reporter_name": validated["reporter_name"],
                },
                "package": package,
            }
        )

    @application.route("/api/reports/submit", methods=["POST"])
    def submit_report():
        payload = request.get_json(silent=True)
        if payload is None:
            store.inc_rejected("Invalid JSON payload on submission.")
            return jsonify({"status": "error", "message": "Expected JSON request body."}), 400

        if not _check_operator_auth(payload):
            store.inc_rejected("Unauthorized submission attempt (missing or invalid operator key).")
            return jsonify({"status": "error", "message": "Invalid or missing operator access key."}), 401

        client_ip = _get_client_ip()
        allowed, retry_after = store.check_rate_limit(client_ip)
        if not allowed:
            store.inc_rejected(f"Rate limit enforced for client ({retry_after}s retry).")
            resp = jsonify(
                {
                    "status": "error",
                    "message": f"Rate limit active. Please wait {retry_after}s before submitting another report.",
                    "retry_after": retry_after,
                }
            )
            resp.status_code = 429
            resp.headers["Retry-After"] = str(retry_after)
            return resp

        validated, err = validate_report_payload(payload, require_auth=True)
        if err or not validated:
            store.inc_rejected(f"Validation rejected: {err}")
            return jsonify({"status": "error", "message": err}), 400

        report_id = f"RPT-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
        created_at = datetime.now(timezone.utc).isoformat()

        dispatch_status, dispatch_summary = dispatch_authorized_report(
            validated, report_id=report_id, created_at=created_at
        )
        package = build_official_report_package(validated, report_id=report_id)

        store.record_submission_timestamp(client_ip)
        store.save_report(
            {
                "id": report_id,
                "created_at": created_at,
                "target": validated["target"],
                "category": validated["category"],
                "details": validated["details"],
                "evidence_url": validated["evidence_url"],
                "reporter_name": validated["reporter_name"],
                "reporter_email": validated["reporter_email"],
                "authorized": True,
                "dispatch_status": dispatch_status,
                "dispatch_summary": dispatch_summary,
                "client_ip": client_ip,
            }
        )

        return (
            jsonify(
                {
                    "status": "success",
                    "message": dispatch_summary,
                    "report": {
                        "id": report_id,
                        "created_at": created_at,
                        "target": validated["target"],
                        "target_url": validated["target_url"],
                        "category": validated["category"],
                        "category_label": validated["category_label"],
                        "dispatch_status": dispatch_status,
                        "dispatch_summary": dispatch_summary,
                        "package": package,
                    },
                }
            ),
            201,
        )

    def _stream_sse():
        def event_stream():
            last_seq = 0
            last_heartbeat = time.time()
            initial = store.get_stats(since_id=0)
            if initial["recent_logs"]:
                last_seq = initial["recent_logs"][-1]["id"]
            yield f"data: {json.dumps(initial)}\n\n"

            while True:
                time.sleep(1)
                stats = store.get_stats(since_id=last_seq)
                now = time.time()
                if stats["recent_logs"] or (now - last_heartbeat) >= 5:
                    if stats["recent_logs"]:
                        last_seq = stats["recent_logs"][-1]["id"]
                    last_heartbeat = now
                    yield f"data: {json.dumps(stats)}\n\n"

        return Response(
            event_stream(),
            mimetype="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
                "Connection": "keep-alive",
            },
        )

    @application.route("/api/stream", methods=["GET"])
    def sse_stream():
        return _stream_sse()

    @application.route("/", methods=["GET"])
    @application.route("/index.html", methods=["GET"])
    @application.route("/dashboard", methods=["GET"])
    def dashboard():
        command = request.args.get("command", "").strip().lower()
        if command == "/logs":
            if request.args.get("stream", "0") == "1":
                return _stream_sse()
            try:
                since_id = max(0, int(request.args.get("since_id", "0")))
            except ValueError:
                since_id = 0
            return jsonify({"status": "success", "data": store.get_stats(since_id=since_id)})

        if command in ("/start", "/stop"):
            return (
                jsonify(
                    {
                        "status": "error",
                        "message": (
                            "Automated mass-reporting commands have been disabled. "
                            "Use the User-Authorized Reporting Console (POST /api/reports/submit)."
                        ),
                    }
                ),
                410,
            )

        if command:
            return jsonify({"status": "error", "message": "Unknown command."}), 400

        index_path = os.path.join(BASE_DIR, "index.html")
        if not os.path.exists(index_path):
            logger.error("Dashboard index.html missing at %s", index_path)
            return Response("<h1>index.html not found</h1>", status=404, mimetype="text/html")

        return send_from_directory(BASE_DIR, "index.html")

    return application


app = create_app()

if __name__ == "__main__":
    port = _parse_int_env("PORT", 8000, minimum=1)
    logger.info("Starting FranciumXD Authorized Reporting server on 0.0.0.0:%d", port)
    app.run(host="0.0.0.0", port=port, threaded=True)
