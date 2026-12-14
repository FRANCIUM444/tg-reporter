"""WSGI/CLI entrypoint for Render and local development."""

from api.app import _parse_int_env, app, logger

if __name__ == "__main__":
    port = _parse_int_env("PORT", 8000, minimum=1)
    logger.info("Starting FranciumXD Authorized Reporting server on 0.0.0.0:%d", port)
    app.run(host="0.0.0.0", port=port, threaded=True)
