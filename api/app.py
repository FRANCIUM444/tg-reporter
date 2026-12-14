import hashlib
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
from bs4 import BeautifulSoup
from dotenv import load_dotenv
from flask import Flask, Response, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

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


def _parse_int_env(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        logger.warning("Invalid integer for %s=%r; using default %d", name, raw, default)
        return default


# =========================================================
# Environment Configuration (No Hardcoded Secrets)
# =========================================================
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

CONFIRMED_HTML_PHRASES = (
    "thank you for your report",
    "report has been submitted",
    "report accepted",
    "successfully submitted",
    "ticket #",
    "reference id:",
)
RATE_LIMIT_HTML_PHRASES = (
    "too many requests",
    "rate limit",
    "rate-limited",
    "try again later",
    "flood wait",
)
REJECTION_HTML_PHRASES = (
    "captcha",
    "verify you are human",
    "validation failed",
    "invalid csrf",
    "csrf token",
    "submission rejected",
    "report rejected",
    "error:",
    "forbidden",
    "blocked",
    "missing required",
)


def load_runtime_settings() -> Dict[str, Any]:
    """Read runtime settings dynamically so tests and Render env updates behave cleanly."""
    default_db = os.path.join(BASE_DIR, "data", "reports.db")
    return {
        "telegram_bot_token": os.environ.get("TELEGRAM_BOT_TOKEN", "").strip(),
        "telegram_mod_chat_id": os.environ.get("TELEGRAM_MOD_CHAT_ID", "").strip(),
        "report_webhook_url": os.environ.get("REPORT_WEBHOOK_URL", "").strip(),
        "support_endpoint_url": os.environ.get("SUPPORT_ENDPOINT_URL", "").strip(),
        "operator_api_key": os.environ.get("OPERATOR_API_KEY", "").strip(),
        "cooldown_seconds": _parse_int_env("REPORT_COOLDOWN_SECONDS", 30, minimum=0),
        "max_reports_per_hour": _parse_int_env("MAX_REPORTS_PER_HOUR", 20, minimum=1),
        "dedup_window_seconds": _parse_int_env("DEDUP_WINDOW_SECONDS", 3600, minimum=0),
        "request_timeout_seconds": _parse_int_env("REQUEST_TIMEOUT_SECONDS", 10, minimum=2),
        "db_path": os.environ.get("REPORT_DB_PATH", default_db).strip() or default_db,
    }


# =========================================================
# Response Validation (Never Assume HTTP 200 = Accepted)
# =========================================================
def evaluate_support_response(
    status_code: int,
    body_text: str,
    content_type: str = "",
) -> Tuple[str, str, Optional[str]]:
    """
    Strictly evaluate a support/moderation endpoint HTTP response.

    Returns (outcome, detail_message, external_ticket_id) where outcome is one of:
      - 'confirmed': Verifiable acceptance confirmation present (only state counted as success)
      - 'rejected': Explicit rejection, validation error, CAPTCHA, or re-rendered form
      - 'rate_limited': Explicit HTTP 429 or soft rate-limit response
      - 'malformed': Empty, invalid JSON, or corrupted response body
      - 'unconfirmed': HTTP 200/2xx without verifiable confirmation markers
    """
    raw = (body_text or "").strip()
    ctype = (content_type or "").lower()

    if status_code == 429:
        return "rate_limited", "Endpoint returned HTTP 429 Too Many Requests.", None

    if status_code in (400, 401, 403, 422):
        return "rejected", f"Endpoint rejected submission with HTTP {status_code}.", None

    if status_code < 200 or status_code >= 300:
        return "unconfirmed", f"Endpoint returned non-2xx HTTP {status_code}.", None

    if not raw:
        return "malformed", "Endpoint returned HTTP 200 with an empty response body.", None

    # JSON response handling
    looks_like_json = "application/json" in ctype or raw.startswith("{") or raw.startswith("[")
    if looks_like_json:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return "malformed", "Endpoint returned invalid/malformed JSON despite HTTP 200.", None

        if not isinstance(data, dict):
            return "malformed", "Endpoint JSON payload must be an object.", None

        status_val = str(data.get("status", "")).strip().lower()
        error_val = str(data.get("error", "")).strip()
        ticket_id = str(data.get("ticket_id") or data.get("confirmation_id") or "").strip() or None

        if status_val == "rate_limited" or "rate_limit" in error_val.lower():
            return "rate_limited", str(data.get("message") or "Rate-limited by endpoint."), None

        if data.get("accepted") is False or status_val in ("rejected", "error", "failed", "invalid") or error_val:
            reason = str(data.get("message") or error_val or "Submission rejected by endpoint.")
            return "rejected", reason, None

        if (data.get("accepted") is True or status_val in ("accepted", "confirmed")) and ticket_id:
            return "confirmed", str(data.get("message") or f"Accepted by endpoint (Ticket: {ticket_id})."), ticket_id

        return (
            "unconfirmed",
            "HTTP 200 JSON lacked verifiable acceptance confirmation and ticket_id.",
            None,
        )

    # HTML / plain text response handling
    soup = BeautifulSoup(raw, "html.parser")
    text_lower = soup.get_text(" ", strip=True).lower()

    # Check if the server silently re-rendered the support form instead of confirming
    if soup.find("form", action=re.compile(r"/support", re.I)) or soup.find("input", {"name": "csrf_token"}):
        return (
            "rejected",
            "HTTP 200 re-rendered the support form without accepting the submission.",
            None,
        )

    if any(phrase in text_lower for phrase in RATE_LIMIT_HTML_PHRASES):
        return "rate_limited", "HTTP 200 response contained rate-limit notice.", None

    if any(phrase in text_lower for phrase in REJECTION_HTML_PHRASES):
        return "rejected", "HTTP 200 response contained rejection, error, or challenge markers.", None

    if any(phrase in text_lower for phrase in CONFIRMED_HTML_PHRASES):
        ticket_match = re.search(r"(?:ticket\s*#|reference\s*id\s*:)\s*([A-Za-z0-9_-]+)", text_lower, re.I)
        ticket_id = ticket_match.group(1).upper() if ticket_match else None
        return "confirmed", "Endpoint returned verifiable HTML confirmation.", ticket_id

    return (
        "unconfirmed",
        "HTTP 200 response lacked any verifiable confirmation marker.",
        None,
    )


# =========================================================
# Audit Persistence & Accurate Counter Store
# =========================================================
class ReportAuditStore:
    """Thread-safe SQLite audit ledger with deduplication and honest outcome counters."""

    def __init__(self, db_path: str):
        self.lock = Lock()
        self.start_time = time.time()
        self.last_target = ""
        self.confirmed_count = 0
        self.unconfirmed_count = 0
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
                        created_ts REAL NOT NULL,
                        dedup_key TEXT NOT NULL,
                        target TEXT NOT NULL,
                        category TEXT NOT NULL,
                        details TEXT NOT NULL,
                        evidence_url TEXT,
                        reporter_name TEXT,
                        reporter_email TEXT NOT NULL,
                        authorized INTEGER NOT NULL,
                        outcome TEXT NOT NULL,
                        external_ticket_id TEXT,
                        dispatch_summary TEXT NOT NULL,
                        client_ip TEXT
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_reports_dedup ON reports(dedup_key, created_ts)"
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
                rows = conn.execute(
                    "SELECT outcome, COUNT(*) AS cnt FROM reports GROUP BY outcome"
                ).fetchall()
                for row in rows:
                    outcome = str(row["outcome"])
                    cnt = int(row["cnt"])
                    if outcome == "confirmed":
                        self.confirmed_count += cnt
                    elif outcome in ("unconfirmed", "malformed", "draft_prepared"):
                        self.unconfirmed_count += cnt
                    else:
                        self.rejected_count += cnt

                latest = conn.execute(
                    "SELECT target FROM reports ORDER BY created_at DESC LIMIT 1"
                ).fetchone()
                if latest:
                    self.last_target = str(latest["target"])
        except sqlite3.Error as exc:
            logger.warning("Could not load historical report counts: %s", exc)

    def add_log(self, level: str, message: str) -> None:
        normalized_level = level.upper()
        with self.lock:
            self.log_seq += 1
            entry = {
                "id": self.log_seq,
                "timestamp": time.time(),
                "level": normalized_level,
                "log": f"{normalized_level}: {message}",
            }
            self.logs.append(entry)

    def record_rejection_event(self, level: str, reason: str) -> None:
        with self.lock:
            self.rejected_count += 1
        self.add_log(level, reason)

    def check_rate_limit(self, client_ip: str, cooldown_seconds: int, max_per_hour: int) -> Tuple[bool, int]:
        now = time.time()
        with self.lock:
            history = self.ip_timestamps.setdefault(client_ip, deque())
            while history and (now - history[0]) > 3600:
                history.popleft()

            if history and cooldown_seconds > 0:
                elapsed = now - history[-1]
                if elapsed < cooldown_seconds:
                    retry_after = int(cooldown_seconds - elapsed) + 1
                    return False, retry_after

            if len(history) >= max_per_hour:
                retry_after = int(3600 - (now - history[0])) + 1
                return False, max(1, retry_after)

            return True, 0

    def record_submission_timestamp(self, client_ip: str) -> None:
        now = time.time()
        with self.lock:
            history = self.ip_timestamps.setdefault(client_ip, deque())
            history.append(now)

    def is_duplicate_submission(self, dedup_key: str, window_seconds: int) -> Optional[str]:
        if window_seconds <= 0 or self.db_path == ":memory:":
            return None
        cutoff = time.time() - window_seconds
        try:
            with closing(self._connect()) as conn:
                row = conn.execute(
                    """
                    SELECT id FROM reports
                    WHERE dedup_key = ? AND created_ts >= ?
                    ORDER BY created_ts DESC LIMIT 1
                    """,
                    (dedup_key, cutoff),
                ).fetchone()
                return str(row["id"]) if row else None
        except sqlite3.Error as exc:
            logger.warning("Duplicate check failed: %s", exc)
            return None

    def save_report(self, record: Dict[str, Any]) -> None:
        outcome = record["outcome"]
        with self.lock:
            self.last_target = record["target"]
            if outcome == "confirmed":
                self.confirmed_count += 1
            elif outcome in ("unconfirmed", "malformed", "draft_prepared"):
                self.unconfirmed_count += 1
            else:
                self.rejected_count += 1

        if self.db_path != ":memory:":
            try:
                with closing(self._connect()) as conn:
                    conn.execute(
                        """
                        INSERT INTO reports (
                            id, created_at, created_ts, dedup_key, target, category, details,
                            evidence_url, reporter_name, reporter_email,
                            authorized, outcome, external_ticket_id, dispatch_summary, client_ip
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            record["id"],
                            record["created_at"],
                            record["created_ts"],
                            record["dedup_key"],
                            record["target"],
                            record["category"],
                            record["details"],
                            record["evidence_url"],
                            record["reporter_name"],
                            record["reporter_email"],
                            1 if record["authorized"] else 0,
                            outcome,
                            record["external_ticket_id"],
                            record["dispatch_summary"],
                            record["client_ip"],
                        ),
                    )
                    conn.commit()
            except sqlite3.Error as exc:
                logger.error("Failed to persist report %s: %s", record["id"], exc)

        log_level = outcome.upper()
        self.add_log(
            log_level,
            f"Report {record['id']} for @{record['target']} [{record['category']}] -> "
            f"{outcome}: {record['dispatch_summary']}",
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
                           outcome, external_ticket_id, dispatch_summary
                    FROM reports
                    ORDER BY created_ts DESC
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
                        "outcome": r["outcome"],
                        "external_ticket_id": r["external_ticket_id"],
                        "dispatch_summary": r["dispatch_summary"],
                    }
                    for r in rows
                ]
        except sqlite3.Error as exc:
            logger.error("Failed to query historical reports: %s", exc)
            return []

    def get_stats(self, since_id: int = 0) -> Dict[str, Any]:
        with self.lock:
            unconfirmed_and_rejected = self.unconfirmed_count + self.rejected_count
            return {
                "mode": "user-authorized-verified",
                "target": self.last_target,
                "confirmed_count": self.confirmed_count,
                "unconfirmed_count": self.unconfirmed_count,
                "rejected_count": self.rejected_count,
                # Compatibility aliases mapped strictly to verified outcomes
                "success_count": self.confirmed_count,
                "error_count": unconfirmed_and_rejected,
                "uptime_seconds": int(time.time() - self.start_time),
                "log_seq": self.log_seq,
                "recent_logs": [entry for entry in self.logs if entry["id"] > since_id],
            }


# =========================================================
# Validation, Deduplication & Official Package Helpers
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
            "Explicit user authorization is required. Confirm the authorization checkbox before submitting.",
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


def compute_dedup_key(validated: Dict[str, Any]) -> str:
    canonical = "|".join(
        [
            validated["target"].lower(),
            validated["category"].lower(),
            validated["reporter_email"].lower(),
            " ".join(validated["details"].lower().split()),
        ]
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_official_report_package(validated: Dict[str, Any], report_id: str) -> Dict[str, Any]:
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

    return {
        "subject": subject,
        "formatted_text": formatted_text,
        "telegram_support_url": "https://telegram.org/support",
        "abuse_mailto_url": f"mailto:abuse@telegram.org?subject={quote(subject)}&body={quote(formatted_text)}",
    }


def dispatch_and_verify_report(
    validated: Dict[str, Any],
    report_id: str,
    created_at: str,
    settings: Dict[str, Any],
    scenario_override: Optional[str] = None,
) -> Tuple[str, str, Optional[str]]:
    """
    Dispatch a single authorized report to configured official endpoints and strictly
    verify confirmation. Never assumes HTTP 200 equals acceptance.
    """
    timeout = settings["request_timeout_seconds"]
    support_url = settings["support_endpoint_url"]

    # 1. Explicit support endpoint (e.g., local mock support server for testing)
    if support_url:
        headers = {"Content-Type": "application/json"}
        if scenario_override:
            headers["X-Mock-Scenario"] = scenario_override

        try:
            resp = requests.post(
                support_url,
                json={
                    "report_id": report_id,
                    "target": validated["target"],
                    "category": validated["category"],
                    "details": validated["details"],
                    "evidence_url": validated["evidence_url"],
                    "reporter_name": validated["reporter_name"],
                    "reporter_email": validated["reporter_email"],
                    "authorized": True,
                },
                headers=headers,
                timeout=timeout,
            )
            return evaluate_support_response(
                resp.status_code,
                resp.text,
                resp.headers.get("Content-Type", ""),
            )
        except requests.RequestException as exc:
            logger.warning("Support endpoint request failed for %s: %s", report_id, exc)
            return "unconfirmed", "Network/request failure contacting configured support endpoint.", None

    # 2. Official Telegram Bot API moderation channel or HTTPS Webhook
    bot_token = settings["telegram_bot_token"]
    chat_id = settings["telegram_mod_chat_id"]
    webhook_url = settings["report_webhook_url"]

    if bot_token and chat_id:
        api_url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        msg = "\n".join(
            [
                "FranciumXD — Authorized Report",
                f"ID: {report_id}",
                f"Timestamp: {created_at}",
                f"Target: @{validated['target']} ({validated['target_url']})",
                f"Category: {validated['category_label']}",
                f"Reporter: {validated['reporter_name']} ({validated['reporter_email']})",
                f"Summary: {validated['details']}",
            ]
        )
        try:
            resp = requests.post(
                api_url,
                json={"chat_id": chat_id, "text": msg, "disable_web_page_preview": True},
                timeout=timeout,
            )
            data = resp.json() if resp.headers.get("Content-Type", "").lower().startswith("application/json") else {}
            if resp.ok and isinstance(data, dict) and data.get("ok") is True:
                msg_id = str(data.get("result", {}).get("message_id", "")) or None
                return "confirmed", "Forwarded and confirmed by Telegram Bot API.", msg_id
            if resp.status_code == 429:
                return "rate_limited", "Telegram Bot API rate-limited the request (HTTP 429).", None
            return "rejected", f"Telegram Bot API did not confirm delivery (HTTP {resp.status_code}).", None
        except (requests.RequestException, ValueError) as exc:
            logger.warning("Telegram Bot dispatch failed for %s: %s", report_id, exc)
            return "unconfirmed", "Telegram Bot API delivery failed or returned malformed JSON.", None

    if webhook_url:
        try:
            resp = requests.post(
                webhook_url,
                json={
                    "event": "user_authorized_report",
                    "service": "franciumxd",
                    "report_id": report_id,
                    "created_at": created_at,
                    **validated,
                },
                timeout=timeout,
            )
            return evaluate_support_response(resp.status_code, resp.text, resp.headers.get("Content-Type", ""))
        except requests.RequestException as exc:
            logger.warning("Webhook dispatch failed for %s: %s", report_id, exc)
            return "unconfirmed", "Authorized webhook request failed.", None

    # 3. No external automated endpoint configured -> prepare draft package, NEVER claim confirmed
    return (
        "draft_prepared",
        "No external submission endpoint configured. Package recorded as unconfirmed draft; "
        "submit manually via Telegram Support or abuse@telegram.org.",
        None,
    )


def _check_operator_auth(settings: Dict[str, Any], payload: Optional[Dict[str, Any]] = None) -> bool:
    expected = settings["operator_api_key"]
    if not expected:
        return True
    provided = request.headers.get("X-Operator-Key", "").strip()
    if not provided and isinstance(payload, dict):
        provided = str(payload.get("operator_key", "")).strip()
    if not provided:
        return False
    return hmac.compare_digest(provided, expected)


# =========================================================
# Flask Application Factory
# =========================================================
def create_app(db_path: Optional[str] = None) -> Flask:
    application = Flask(__name__)
    application.wsgi_app = ProxyFix(application.wsgi_app, x_for=1, x_proto=1, x_host=1)

    settings = load_runtime_settings()
    store = ReportAuditStore(db_path or settings["db_path"])
    application.config["AUDIT_STORE"] = store
    store.add_log(
        "INFO",
        "FranciumXD service ready (strict response verification enabled; unconfirmed submissions are never marked SUCCESS).",
    )

    @application.after_request
    def add_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        return response

    @application.errorhandler(HTTPException)
    def handle_http_exception(exc: HTTPException):
        if request.path.startswith("/api/") or request.args.get("command"):
            return jsonify({"status": "error", "error": exc.name, "message": exc.description}), exc.code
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
        runtime = load_runtime_settings()
        stats = store.get_stats()
        return jsonify(
            {
                "status": "ok",
                "service": "franciumxd-authorized-reporter",
                "uptime_seconds": stats["uptime_seconds"],
                "integrations": {
                    "support_endpoint_configured": bool(runtime["support_endpoint_url"]),
                    "telegram_bot_configured": bool(runtime["telegram_bot_token"] and runtime["telegram_mod_chat_id"]),
                    "webhook_configured": bool(runtime["report_webhook_url"]),
                    "operator_key_required": bool(runtime["operator_api_key"]),
                },
            }
        )

    @application.route("/api/config", methods=["GET"])
    def public_config():
        runtime = load_runtime_settings()
        return jsonify(
            {
                "status": "success",
                "categories": [{"id": k, "label": v} for k, v in REPORT_CATEGORIES.items()],
                "cooldown_seconds": runtime["cooldown_seconds"],
                "max_reports_per_hour": runtime["max_reports_per_hour"],
                "dedup_window_seconds": runtime["dedup_window_seconds"],
                "operator_key_required": bool(runtime["operator_api_key"]),
                "integrations": {
                    "support_endpoint_configured": bool(runtime["support_endpoint_url"]),
                    "telegram_bot_configured": bool(runtime["telegram_bot_token"] and runtime["telegram_mod_chat_id"]),
                    "webhook_configured": bool(runtime["report_webhook_url"]),
                },
            }
        )

    @application.route("/api/status", methods=["GET"])
    def api_status():
        try:
            since_id = max(0, int(request.args.get("since_id", "0")))
        except ValueError:
            return jsonify({"status": "error", "message": "Invalid since_id parameter"}), 400
        return jsonify({"status": "success", "data": store.get_stats(since_id=since_id)})

    @application.route("/api/reports", methods=["GET"])
    def list_reports():
        try:
            limit = min(100, max(1, int(request.args.get("limit", "25"))))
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
                "package": build_official_report_package(validated, "PREVIEW"),
            }
        )

    @application.route("/api/reports/submit", methods=["POST"])
    def submit_report():
        runtime = load_runtime_settings()
        payload = request.get_json(silent=True)
        if payload is None:
            store.record_rejection_event("REJECTED", "Expected JSON request body.")
            return jsonify({"status": "error", "message": "Expected JSON request body."}), 400

        if not _check_operator_auth(runtime, payload):
            store.record_rejection_event("REJECTED", "Invalid or missing operator access key.")
            return jsonify({"status": "error", "message": "Invalid or missing operator access key."}), 401

        client_ip = request.remote_addr or "unknown"
        allowed, retry_after = store.check_rate_limit(
            client_ip, runtime["cooldown_seconds"], runtime["max_reports_per_hour"]
        )
        if not allowed:
            store.record_rejection_event("RATE_LIMITED", f"Client cooldown active ({retry_after}s retry).")
            resp = jsonify(
                {
                    "status": "error",
                    "outcome": "rate_limited",
                    "message": f"Rate limit active. Please wait {retry_after}s before submitting again.",
                    "retry_after": retry_after,
                }
            )
            resp.status_code = 429
            resp.headers["Retry-After"] = str(retry_after)
            return resp

        validated, err = validate_report_payload(payload, require_auth=True)
        if err or not validated:
            store.record_rejection_event("REJECTED", f"Validation failed: {err}")
            return jsonify({"status": "error", "outcome": "rejected", "message": err}), 400

        dedup_key = compute_dedup_key(validated)
        existing_id = store.is_duplicate_submission(dedup_key, runtime["dedup_window_seconds"])
        if existing_id:
            store.record_rejection_event(
                "REJECTED",
                f"Duplicate report blocked for @{validated['target']} (matches {existing_id}).",
            )
            return (
                jsonify(
                    {
                        "status": "error",
                        "outcome": "duplicate_rejected",
                        "message": f"Duplicate submission blocked. Matches existing record {existing_id}.",
                    }
                ),
                409,
            )

        report_id = f"RPT-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
        now_ts = time.time()
        created_at = datetime.now(timezone.utc).isoformat()
        scenario_override = request.headers.get("X-Mock-Scenario", "").strip() or None

        outcome, summary, ticket_id = dispatch_and_verify_report(
            validated,
            report_id=report_id,
            created_at=created_at,
            settings=runtime,
            scenario_override=scenario_override,
        )
        package = build_official_report_package(validated, report_id=report_id)

        store.record_submission_timestamp(client_ip)
        store.save_report(
            {
                "id": report_id,
                "created_at": created_at,
                "created_ts": now_ts,
                "dedup_key": dedup_key,
                "target": validated["target"],
                "category": validated["category"],
                "details": validated["details"],
                "evidence_url": validated["evidence_url"],
                "reporter_name": validated["reporter_name"],
                "reporter_email": validated["reporter_email"],
                "authorized": True,
                "outcome": outcome,
                "external_ticket_id": ticket_id,
                "dispatch_summary": summary,
                "client_ip": client_ip,
            }
        )

        # Only 'confirmed' may report status='confirmed'; unconfirmed/rejected never return false success
        http_code = 201 if outcome in ("confirmed", "draft_prepared") else 502
        if outcome == "rate_limited":
            http_code = 429
        elif outcome == "rejected":
            http_code = 422

        return (
            jsonify(
                {
                    "status": "confirmed" if outcome == "confirmed" else "unconfirmed",
                    "outcome": outcome,
                    "confirmed": outcome == "confirmed",
                    "message": summary,
                    "report": {
                        "id": report_id,
                        "created_at": created_at,
                        "target": validated["target"],
                        "target_url": validated["target_url"],
                        "category": validated["category"],
                        "category_label": validated["category_label"],
                        "outcome": outcome,
                        "confirmed": outcome == "confirmed",
                        "external_ticket_id": ticket_id,
                        "dispatch_summary": summary,
                        "package": package,
                    },
                }
            ),
            http_code,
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
                            "Automated proxy mass-reporting has been disabled. "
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
    logger.info("Starting FranciumXD Server on 0.0.0.0:%d", port)
    app.run(host="0.0.0.0", port=port, threaded=True)
