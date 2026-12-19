"""Flask API.  Run: python -m app.api   (see README.md)"""
import logging
import os
import queue
import re
from dataclasses import dataclass, field
from pathlib import Path
from flask import Flask, Response, g, jsonify, request, send_from_directory
from scanner.configgen import build_config
from scanner.fixtures import stamp
from scanner import scan_observation, URLRejected, validate_url
from scanner.fetcher import fetch
from .compare import compare
from .jobs import JobRunner, ScanFailure
from .pdfreport import DISCLAIMER, build_pdf
from .ratelimit import RateLimiter
from .store import Store

ROOT = Path(__file__).resolve().parents[1]
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
log = logging.getLogger("vulnscan.api")


@dataclass
class Config:
    db_path: str = ":memory:"
    live_enabled: bool = False                    # live fetching is OFF unless explicitly enabled
    allowed_hosts: frozenset = frozenset()        # authorised targets (required when live is enabled)
    fixtures: str = "fixtures/http_observations.json"
    workers: int = 2
    scan_limit: int = 5                           # scans per user per window
    scan_window: float = 60.0
    auth_limit: int = 10                          # register/login attempts per IP per window
    start_workers: bool = True
    inline_jobs: bool = False                     # run scans inside the request instead of a background thread
    token_ttl_days: float = 7                     # logins expire after this many days
    fetch_kwargs: dict = field(default_factory=dict)  # tests may inject resolver/ip_policy

    @classmethod
    def from_env(cls):
        hosts = frozenset(h.strip().lower() for h in os.environ.get("VULNSCAN_ALLOWED_HOSTS", "").split(",") if h.strip())
        return cls(db_path=os.environ.get("VULNSCAN_DB", "vulnscan.db"),
                   live_enabled=os.environ.get("VULNSCAN_ALLOW_LIVE") == "1", allowed_hosts=hosts,
                   inline_jobs=os.environ.get("VULNSCAN_INLINE") == "1")


def _key(url):
    t = validate_url(url, resolve=False)
    return t.url.rstrip("/")


def load_fixtures(cfg):
    import json
    fixtures = {}
    p = ROOT / cfg.fixtures
    if p.exists():
        for o in json.loads(p.read_text(encoding="utf-8")):
            fixtures[_key(o["url"])] = stamp(o)
    return fixtures


def build_scan_fn(cfg):
    """Live fetch for hosts on the authorised list (when live mode is on); recorded demo observations otherwise."""
    fixtures = load_fixtures(cfg)

    def scan(url):
        try:
            host, recorded = validate_url(url, resolve=False).host, fixtures.get(_key(url))
        except URLRejected as e:
            raise ScanFailure(f"Target rejected: {e}")
        if cfg.live_enabled and host in cfg.allowed_hosts:
            obs = fetch(url, allowed_hosts=cfg.allowed_hosts, **cfg.fetch_kwargs)
        elif recorded is not None:
            obs = recorded
        elif cfg.live_enabled:
            raise ScanFailure("This site is not on the authorised list, so it cannot be scanned.")
        else:
            raise ScanFailure("Live scanning is disabled; no recorded observation exists for this URL.")
        try:
            return scan_observation(obs)
        except (ValueError, URLRejected) as e:
            raise ScanFailure(f"Target rejected: {e}")
    return scan


def create_app(cfg=None):
    cfg = cfg or Config()
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    store = Store(cfg.db_path, int(cfg.token_ttl_days * 86400))
    store.fail_stale_running()
    demo_keys = set(load_fixtures(cfg))
    runner = JobRunner(store, build_scan_fn(cfg), workers=cfg.workers, inline=cfg.inline_jobs)
    if cfg.start_workers and not cfg.inline_jobs:
        runner.start()
    app.store, app.runner = store, runner
    scan_rl, auth_rl = RateLimiter(cfg.scan_limit, cfg.scan_window), RateLimiter(cfg.auth_limit, cfg.scan_window)

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
        return resp

    def err(msg, code):
        return jsonify(error=msg), code

    @app.errorhandler(413)
    def too_big(_):
        return err("request too large", 413)

    def auth(fn):
        def wrapper(*a, **kw):
            m = re.match(r"^Bearer ([A-Za-z0-9_\-]{20,100})$", request.headers.get("Authorization", ""))
            uid = store.user_for_token(m.group(1)) if m else None
            if not uid:
                return err("authentication required", 401)
            g.uid = uid
            return fn(*a, **kw)
        wrapper.__name__ = fn.__name__
        return wrapper

    def creds():
        body = request.get_json(silent=True) or {}
        u, p = body.get("username"), body.get("password")
        if not (isinstance(u, str) and USERNAME_RE.match(u) and isinstance(p, str) and 8 <= len(p) <= 128):
            return None
        return u, p

    @app.get("/")
    def index():
        return send_from_directory(ROOT / "app/static", "index.html")

    @app.get("/static/<path:name>")
    def static_files(name):
        return send_from_directory(ROOT / "app/static", name)

    @app.get("/api/config")
    def config():
        return jsonify(live_enabled=cfg.live_enabled, disclaimer=DISCLAIMER, demo_targets=sorted(_demo_targets(cfg)),
                       live_hosts=sorted(cfg.allowed_hosts) if cfg.live_enabled else [])

    @app.post("/api/register")
    def register():
        if not auth_rl.allow(request.remote_addr):
            return err("too many attempts", 429)
        c = creds()
        if not c:
            return err("username must be 3-32 chars [A-Za-z0-9_.-]; password 8-128 chars", 400)
        uid = store.create_user(*c)
        if not uid:
            return err("username unavailable", 409)
        return jsonify(token=store.issue_token(uid)), 201

    @app.post("/api/login")
    def login():
        if not auth_rl.allow(request.remote_addr):
            return err("too many attempts", 429)
        c = creds()
        uid = store.verify_user(*c) if c else None
        if not uid:
            return err("invalid credentials", 401)
        return jsonify(token=store.issue_token(uid))

    @app.post("/api/scan")
    @auth
    def start_scan():
        if not scan_rl.allow(g.uid):
            return err("rate limit exceeded; try again later", 429)
        body = request.get_json(silent=True) or {}
        try:
            target = validate_url(body.get("url"), resolve=False)
            if cfg.live_enabled and target.host not in cfg.allowed_hosts and _key(target.url) not in demo_keys:
                return err("host is not on the authorised target list", 403)
        except URLRejected as e:
            return err(f"URL rejected: {e}", 400)
        sid = store.create_scan(g.uid, target.url)
        try:
            runner.submit(sid)
        except queue.Full:
            store.fail(sid, "queued", "server busy")
            return err("server busy; try again later", 503)
        state = store.get_scan(sid, g.uid)["state"] if cfg.inline_jobs else "queued"
        return jsonify(id=sid, state=state), 202

    def owned(scan_id):
        row = store.get_scan(scan_id, g.uid)
        return row

    @app.get("/api/scan/<scan_id>/status")
    @auth
    def status(scan_id):
        row = owned(scan_id)
        if not row:
            return err("not found", 404)
        return jsonify(id=row["id"], state=row["state"], error=row["error"], created_at=row["created_at"],
                       started_at=row["started_at"], finished_at=row["finished_at"])

    @app.get("/api/scan/<scan_id>")
    @auth
    def result(scan_id):
        row = owned(scan_id)
        if not row:
            return err("not found", 404)
        if row["state"] != "completed":
            return err(f"scan is {row['state']}", 409)
        import json
        report = json.loads(row["report"])
        prev = store.previous_completed(g.uid, row["url"], row["rid"])
        return jsonify(id=row["id"], report=report, comparison=compare(json.loads(prev["report"]), report) if prev else None)

    @app.get("/api/scan/<scan_id>/pdf")
    @auth
    def pdf(scan_id):
        row = owned(scan_id)
        if not row:
            return err("not found", 404)
        if row["state"] != "completed":
            return err(f"scan is {row['state']}", 409)
        import json
        return Response(build_pdf(json.loads(row["report"]), scan_id), mimetype="application/pdf",
                        headers={"Content-Disposition": 'attachment; filename="vulnscan-report.pdf"'})

    @app.get("/api/scan/<scan_id>/config")
    @auth
    def config_snippet(scan_id):
        server = request.args.get("server", "nginx")
        if server not in ("nginx", "apache", "express", "prompt"):
            return err("server must be nginx, apache, express or prompt", 400)
        row = owned(scan_id)
        if not row:
            return err("not found", 404)
        if row["state"] != "completed":
            return err(f"scan is {row['state']}", 409)
        import json
        return jsonify(server=server, config=build_config(json.loads(row["report"]), server))

    @app.delete("/api/scan/<scan_id>")
    @auth
    def delete(scan_id):
        return ("", 204) if store.delete_scan(scan_id, g.uid) else err("not found", 404)

    @app.get("/api/history")
    @auth
    def history():
        return jsonify(scans=[dict(r) for r in store.history(g.uid)])

    return app


def _demo_targets(cfg):
    import json
    p = ROOT / cfg.fixtures
    return [o["url"] for o in json.loads(p.read_text(encoding="utf-8"))] if p.exists() else []


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    create_app(Config.from_env()).run(host="127.0.0.1", port=int(os.environ.get("PORT", "5000")))
