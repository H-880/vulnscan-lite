"""SQLite persistence: users, API tokens (hashed), scans.  All times are UTC ISO-8601."""
import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
from datetime import datetime, timezone

STATES = ("queued", "running", "completed", "failed")
TRANSITIONS = {"queued": {"running", "failed"}, "running": {"completed", "failed", "queued"},
               "completed": set(), "failed": set()}


class InvalidTransition(Exception):
    pass


def utcnow():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _hash_pw(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)


def _tok_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


class Store:
    def __init__(self, path=":memory:", token_ttl=7 * 86400):
        self.token_ttl = token_ttl
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.db.executescript("""
            CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL,
                salt BLOB NOT NULL, pw_hash BLOB NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS tokens(token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY, owner_id TEXT NOT NULL, url TEXT NOT NULL,
                state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
                started_at TEXT, finished_at TEXT, error TEXT, scheme_version TEXT,
                score INTEGER, grade TEXT, coverage REAL, report TEXT);
            CREATE INDEX IF NOT EXISTS scans_owner ON scans(owner_id, created_at);
            """)
            self.db.commit()

    def _run(self, sql, args=()):
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur

    def _one(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchone()

    def _all(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    # ---- users / tokens
    def create_user(self, username, password):
        uid, salt = secrets.token_urlsafe(12), secrets.token_bytes(16)
        try:
            self._run("INSERT INTO users VALUES(?,?,?,?,?)", (uid, username.lower(), salt, _hash_pw(password, salt), utcnow()))
        except sqlite3.IntegrityError:
            return None
        return uid

    def verify_user(self, username, password):
        row = self._one("SELECT * FROM users WHERE username=?", (username.lower(),))
        salt = row["salt"] if row else b"\0" * 16  # same work whether or not the user exists
        ok = hmac.compare_digest(_hash_pw(password, salt), row["pw_hash"] if row else b"\0" * 32)
        return row["id"] if row and ok else None

    def issue_token(self, user_id):
        token = secrets.token_urlsafe(32)
        self._run("INSERT INTO tokens VALUES(?,?,?)", (_tok_hash(token), user_id, utcnow()))
        return token  # only the hash is stored

    def user_for_token(self, token):
        row = self._one("SELECT user_id, created_at FROM tokens WHERE token_hash=?", (_tok_hash(token),))
        if not row:
            return None
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(row["created_at"].replace("Z", "+00:00"))).total_seconds()
        if age > self.token_ttl:  # expired logins are removed and refused
            self._run("DELETE FROM tokens WHERE token_hash=?", (_tok_hash(token),))
            return None
        return row["user_id"]

    # ---- scans
    def create_scan(self, owner_id, url):
        sid = secrets.token_urlsafe(16)  # opaque, unguessable
        self._run("INSERT INTO scans(id,owner_id,url,state,created_at) VALUES(?,?,?,?,?)", (sid, owner_id, url, "queued", utcnow()))
        return sid

    def get_scan(self, scan_id, owner_id):
        """Ownership enforced in the query itself: other users' ids look like 'not found'."""
        return self._one("SELECT rowid AS rid, * FROM scans WHERE id=? AND owner_id=?", (scan_id, owner_id))

    def get_scan_internal(self, scan_id):
        return self._one("SELECT * FROM scans WHERE id=?", (scan_id,))

    def transition(self, scan_id, old, new, **fields):
        if new not in TRANSITIONS.get(old, ()):
            raise InvalidTransition(f"{old} -> {new}")
        sets, args = ["state=?"], [new]
        if new == "running":
            sets += ["started_at=?", "attempts=attempts+1"]; args.append(utcnow())
        if new in ("completed", "failed"):
            sets.append("finished_at=?"); args.append(utcnow())
        for k in ("error", "report", "score", "grade", "coverage", "scheme_version"):
            if k in fields:
                sets.append(f"{k}=?"); args.append(fields[k])
        cur = self._run(f"UPDATE scans SET {','.join(sets)} WHERE id=? AND state=?", (*args, scan_id, old))
        if cur.rowcount != 1:
            raise InvalidTransition(f"{scan_id}: not in state {old}")

    def complete(self, scan_id, report):
        self.transition(scan_id, "running", "completed", report=json.dumps(report), score=report["score"],
                        grade=report["grade"], coverage=report["coverage"], scheme_version=report["scoring_scheme"])

    def fail(self, scan_id, old, message):
        self.transition(scan_id, old, "failed", error=message)

    def history(self, owner_id, limit=100):
        return self._all("SELECT id,url,state,created_at,score,grade,coverage,scheme_version FROM scans "
                         "WHERE owner_id=? ORDER BY created_at DESC, rowid DESC LIMIT ?", (owner_id, limit))

    def previous_completed(self, owner_id, url, rid):
        """Newest completed scan of the same URL by the same owner that was created before `rid`."""
        return self._one("SELECT report FROM scans WHERE owner_id=? AND url=? AND state='completed' AND rowid<? "
                         "ORDER BY rowid DESC LIMIT 1", (owner_id, url, rid))

    def delete_scan(self, scan_id, owner_id):
        return self._run("DELETE FROM scans WHERE id=? AND owner_id=?", (scan_id, owner_id)).rowcount == 1

    def fail_stale_running(self):
        """Startup recovery: jobs left 'running' by a crashed worker become failed."""
        return self._run("UPDATE scans SET state='failed', error='worker restarted', finished_at=? WHERE state='running'",
                         (utcnow(),)).rowcount
