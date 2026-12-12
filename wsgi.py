"""Production entry point:  gunicorn wsgi:app --workers 1 --threads 4
One worker process only: the job queue and rate limiter live in process memory."""
import os
from app.api import create_app, Config

cfg = Config.from_env()
if "VULNSCAN_DB" not in os.environ:      # demo default: data lives in memory and resets on restart
    cfg.db_path = ":memory:"
app = create_app(cfg)
