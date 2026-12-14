# FranciumXD — Verified Telegram Reporting Portal

A Flask web application and dashboard for single-target, user-authorized report preparation, validation, deduplication, and strict external confirmation checking.

## Key Engineering Fixes

- **Eliminated False-Positive `SUCCESS` Reporting:** Never treats bare HTTP `200` as report acceptance. Responses are parsed by `evaluate_support_response()` in `api/app.py` to distinguish `confirmed`, `rejected` (including HTTP `200` re-rendered forms, CAPTCHAs, and validation errors), `rate_limited`, `malformed`, and `unconfirmed` (`draft_prepared`).
- **Removed Mass-Reporting & Proxy Evasion:** Replaced unbounded multi-threaded proxy loops (`scrape.py`, `*_proxies.txt`) and fake email/phone generation with single-target, user-authorized submissions, cooldowns, and SHA-256 deduplication.
- **Accurate State Counters & Logging:** Separates `confirmed_count`, `unconfirmed_count`, and `rejected_count`; logs all outcomes transparently to `stdout` and the live SSE stream (`/api/stream`).
- **Controlled Mock Support Endpoint (`mock_support.py`):** Simulates `accepted`, `accepted_html`, `rejected_http200_form`, `rejected_http200_error`, `rejected_http403`, `rate_limited`, `rate_limited_http200`, `malformed_json`, `malformed_empty`, and `unconfirmed_http200` scenarios.

## Local Testing

```bash
pip install -r requirements.txt
python -m unittest discover -s tests -v
```

Run the main app locally:

```bash
python app.py
```

*(Optional)* Run the mock support endpoint on port `9001` in another terminal for manual local testing:

```bash
python mock_support.py
```

## Render Deployment

- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `gunicorn app:app --worker-class gthread --workers 1 --threads 8 --bind 0.0.0.0:$PORT --timeout 120`
- **Health Check Path:** `/health`
- **Blueprint:** `render.yaml`
