# FranciumXD — Authorized Telegram Reporting Portal

A Flask web application and dashboard for preparing, reviewing, auditing, and dispatching **single-target, user-authorized** Telegram abuse reports through official channels.

## Key Features

- **Preserved Dashboard Design (`index.html`)**: Responsive FranciumXD SPA interface with live SSE audit stream, real-time metrics, report preview/submission console, audit history viewer, and runtime configuration panel.
- **User-Authorized Workflow (`api/app.py`)**:
  - Validates single Telegram `@username` or `https://t.me/<username>` targets (no batch/mass targeting).
  - Requires structured violation category, evidence description, valid reporter email, and explicit user authorization confirmation (`authorized: true`).
  - Enforces per-IP cooldown and hourly rate limits.
  - Persists an immutable SQLite audit trail (`data/reports.db` by default).
  - Generates a formatted official report package (`https://telegram.org/support` + `mailto:abuse@telegram.org`) and optionally forwards authorized reports via the official Telegram Bot API or an HTTPS moderation webhook.
- **Render-Ready**: Binds to `PORT`, ships with `render.yaml`, exposes `/health` for Render health checks, and runs under `gunicorn` (`gthread` worker) or `python api/app.py`.

## Project Structure

```text
.
├── api/
│   ├── __init__.py
│   └── app.py          # Flask application factory, API routes, SSE stream, SQLite audit store
├── app.py              # Root WSGI / CLI entrypoint
├── index.html          # Preserved FranciumXD dashboard frontend
├── requirements.txt    # Python dependencies
├── render.yaml         # Render Blueprint deployment configuration
├── .env.example        # Environment variable template (no real secrets)
├── .gitignore
└── README.md
```

## Environment Variables

Configure these in your `.env` file locally or in **Render Dashboard -> Environment**:

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `PORT` | Provided by Render | `8000` | Port the HTTP server listens on |
| `LOG_LEVEL` | No | `INFO` | Python logging level (`DEBUG`, `INFO`, `WARNING`, `ERROR`) |
| `OPERATOR_API_KEY` | Recommended | _(empty)_ | Shared access key (`X-Operator-Key` header or dashboard field) required to submit reports when set |
| `TELEGRAM_BOT_TOKEN` | Optional | _(empty)_ | Official BotFather token used to forward authorized reports to `TELEGRAM_MOD_CHAT_ID` |
| `TELEGRAM_MOD_CHAT_ID` | Optional | _(empty)_ | Destination Telegram chat/channel ID for moderation alerts (required if `TELEGRAM_BOT_TOKEN` is set) |
| `REPORT_WEBHOOK_URL` | Optional | _(empty)_ | HTTPS webhook endpoint to receive JSON payloads for authorized reports |
| `REPORT_COOLDOWN_SECONDS` | No | `30` | Minimum seconds between submissions per client IP |
| `MAX_REPORTS_PER_HOUR` | No | `20` | Maximum submissions per hour per client IP |
| `REPORT_DB_PATH` | No | `data/reports.db` | SQLite file path for audit history |

> **Security Note:** Never hardcode credentials or commit `.env` files to Git.

## Local Setup & Testing

```bash
pip install -r requirements.txt
python app.py
```

Open `http://localhost:8000` in your browser or check `http://localhost:8000/health`.

## Deploying on Render

### Exact Render Commands

- **Build Command:**
  ```bash
  pip install -r requirements.txt
  ```
- **Start Command:**
  ```bash
  gunicorn app:app --worker-class gthread --workers 1 --threads 8 --bind 0.0.0.0:$PORT --timeout 120
  ```
  *(Note: If an existing Render Web Service still uses `python api/app.py`, that also runs cleanly on `0.0.0.0:$PORT`, though `gunicorn` with `gthread` is recommended for production.)*
- **Health Check Path:** `/health`

### Step-by-Step Deployment

1. Push the updated files to GitHub (`FRANCIUM444/tg-reporter`).
2. In [Render Dashboard](https://dashboard.render.com/), either:
   - Click **New +** -> **Blueprint** and select the repo to auto-import `render.yaml`, **or**
   - Update your existing Web Service's **Start Command** to `gunicorn app:app --worker-class gthread --workers 1 --threads 8 --bind 0.0.0.0:$PORT --timeout 120` and **Health Check Path** to `/health`, then click **Manual Deploy -> Deploy latest commit**.
3. Add any optional environment variables (`OPERATOR_API_KEY`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_MOD_CHAT_ID`, `REPORT_WEBHOOK_URL`) under **Environment**.
4. Open your live `.onrender.com` URL once status shows **Live**.
