"""Production entry point:  gunicorn wsgi:app --workers 1 --threads 4
Scans run inside the request (inline), so they never depend on a background thread surviving on a small free server.
Set VULNSCAN_INLINE=0 to use the background worker queue instead.
One worker process only: the rate limiter and the in-memory demo database live in process memory."""
import os
from app.api import create_app, Config

cfg = Config.from_env()
if "VULNSCAN_DB" not in os.environ:      # demo default: data lives in memory and resets on restart
    cfg.db_path = ":memory:"
cfg.inline_jobs = os.environ.get("VULNSCAN_INLINE") != "0"
app = create_app(cfg)
