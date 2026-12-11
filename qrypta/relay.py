"""
Qrypta blind relay server.

The relay is deliberately "dumb": it stores public keys and opaque encrypted
envelopes, and forwards them. It never sees passwords, private keys, shared
secrets or plaintext. Authentication is a hybrid-signature challenge/response
against the identity key registered at sign-up (no passwords on the server).

Run:  python -m qrypta relay --host 127.0.0.1 --port 5000
"""
from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque
from functools import wraps

from flask import Flask, g, jsonify, request

from . import crypto as C

USERNAME_RE_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789_.-")
MAX_ENVELOPE_BYTES = 128 * 1024
TOKEN_TTL = 12 * 3600
CHALLENGE_TTL = 120
MESSAGE_RETENTION = 30 * 24 * 3600
MAX_OTPKS_PER_USER = 100

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username   TEXT PRIMARY KEY,
    identity   TEXT NOT NULL,          -- JSON: hybrid identity public keys
    prekey     TEXT NOT NULL,          -- JSON: current signed prekey bundle
    created    INTEGER NOT NULL,
    last_seen  INTEGER
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    username   TEXT NOT NULL,
    expires    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS envelopes (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_id     TEXT UNIQUE NOT NULL,
    sender     TEXT NOT NULL,
    recipient  TEXT NOT NULL,
    body       TEXT NOT NULL,          -- opaque JSON envelope
    received   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_env_rcpt ON envelopes(recipient, seq);
CREATE INDEX IF NOT EXISTS ix_env_sender ON envelopes(sender, seq);
CREATE TABLE IF NOT EXISTS otpks (
    username   TEXT NOT NULL,
    key_id     TEXT NOT NULL,
    body       TEXT NOT NULL,          -- JSON {prekey, sig}
    PRIMARY KEY (username, key_id)
);
CREATE TABLE IF NOT EXISTS receipts (
    msg_id     TEXT NOT NULL,
    viewer     TEXT NOT NULL,
    kind       TEXT NOT NULL,
    at         INTEGER NOT NULL,
    PRIMARY KEY (msg_id, viewer, kind)
);
"""


class RateLimiter:
    """Sliding-window limiter, keyed per client IP + bucket name."""

    def __init__(self):
        self.hits: dict[str, deque] = defaultdict(deque)
        self.lock = threading.Lock()

    def allow(self, key: str, limit: int, window: int) -> bool:
        now = time.monotonic()
        with self.lock:
            q = self.hits[key]
            while q and now - q[0] > window:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            return True


def create_app(db_path: str = "relay.db") -> Flask:
    import json

    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_ENVELOPE_BYTES + 16 * 1024
    limiter = RateLimiter()
    challenges: dict[str, tuple[str, float]] = {}
    ch_lock = threading.Lock()
    claim_lock = threading.Lock()

    def db() -> sqlite3.Connection:
        if "db" not in g:
            g.db = sqlite3.connect(db_path, timeout=10)
            g.db.row_factory = sqlite3.Row
            g.db.execute("PRAGMA journal_mode=WAL")
        return g.db

    @app.teardown_appcontext
    def _close(_exc):
        conn = g.pop("db", None)
        if conn is not None:
            conn.close()

    with sqlite3.connect(db_path) as conn:
        conn.executescript(SCHEMA)

    def err(msg: str, code: int = 400):
        return jsonify({"ok": False, "error": msg}), code

    def limited(bucket: str, limit: int, window: int):
        def deco(fn):
            @wraps(fn)
            def inner(*a, **kw):
                if not limiter.allow(f"{bucket}:{request.remote_addr}", limit, window):
                    return err("rate limit exceeded", 429)
                return fn(*a, **kw)
            return inner
        return deco

    def auth_required(fn):
        @wraps(fn)
        def inner(*a, **kw):
            hdr = request.headers.get("Authorization", "")
            if not hdr.startswith("Bearer "):
                return err("missing token", 401)
            th = hashlib.sha256(hdr[7:].encode()).hexdigest()
            row = db().execute("SELECT username, expires FROM sessions WHERE token_hash=?", (th,)).fetchone()
            if not row or row["expires"] < time.time():
                return err("invalid or expired token", 401)
            g.user = row["username"]
            db().execute("UPDATE users SET last_seen=? WHERE username=?", (int(time.time()), g.user))
            db().commit()
            return fn(*a, **kw)
        return inner

    def valid_username(u) -> bool:
        return isinstance(u, str) and 3 <= len(u) <= 32 and set(u) <= USERNAME_RE_CHARS

    def valid_bundle(identity: dict, bundle: dict) -> bool:
        try:
            pk = bundle["prekey"]
            for k in ("id", "created", "x25519", "mlkem768"):
                pk[k]
            return C.verify_hybrid(identity, C.canonical(pk), bundle["prekey_sig"])
        except (KeyError, TypeError):
            return False

    # ------------------------------------------------------------------ routes
    @app.get("/v1/health")
    def health():
        return jsonify({"ok": True, "service": "qrypta-relay", "protocol": C.PROTOCOL_VERSION,
                        "kem": C.KEM_SUITE, "sig": C.SIG_SUITE})

    @app.post("/v1/register")
    @limited("register", 10, 3600)
    def register():
        d = request.get_json(silent=True) or {}
        user, identity, bundle, proof = d.get("username"), d.get("identity"), d.get("bundle"), d.get("proof")
        if not valid_username(user):
            return err("username must be 3-32 chars: a-z 0-9 _ . -")
        if not isinstance(identity, dict) or not valid_bundle(identity, bundle or {}):
            return err("invalid identity or prekey signature")
        # proof of possession: sign the registration statement with the identity key
        if not C.verify_hybrid(identity, C.canonical({"register": user, "identity": identity}), proof or {}):
            return err("proof of possession failed")
        try:
            db().execute("INSERT INTO users(username, identity, prekey, created) VALUES (?,?,?,?)",
                         (user, json.dumps(identity), json.dumps(bundle), int(time.time())))
            db().commit()
        except sqlite3.IntegrityError:
            return err("username already taken", 409)
        return jsonify({"ok": True, "fingerprint": C.fingerprint(identity)})

    @app.post("/v1/auth/challenge")
    @limited("auth", 30, 300)
    def challenge():
        user = (request.get_json(silent=True) or {}).get("username")
        nonce = C.b64e(secrets.token_bytes(32))
        with ch_lock:
            now = time.time()
            for k in [k for k, (_, t) in challenges.items() if now - t > CHALLENGE_TTL]:
                del challenges[k]
            challenges[f"{user}:{nonce}"] = (nonce, now)
        return jsonify({"ok": True, "nonce": nonce})   # same response for unknown users (no enumeration)

    @app.post("/v1/auth/verify")
    @limited("auth", 30, 300)
    def verify():
        d = request.get_json(silent=True) or {}
        user, nonce, sig = d.get("username"), d.get("nonce"), d.get("signature")
        with ch_lock:
            entry = challenges.pop(f"{user}:{nonce}", None)
        if not entry or time.time() - entry[1] > CHALLENGE_TTL:
            return err("challenge expired", 401)
        row = db().execute("SELECT identity FROM users WHERE username=?", (user,)).fetchone()
        stmt = C.canonical({"auth": user, "nonce": nonce, "relay": "qrypta"})
        if not row or not C.verify_hybrid(json.loads(row["identity"]), stmt, sig or {}):
            return err("authentication failed", 401)
        token = secrets.token_urlsafe(32)
        db().execute("DELETE FROM sessions WHERE expires < ?", (int(time.time()),))
        db().execute("INSERT INTO sessions VALUES (?,?,?)",
                     (hashlib.sha256(token.encode()).hexdigest(), user, int(time.time()) + TOKEN_TTL))
        db().commit()
        return jsonify({"ok": True, "token": token, "expires_in": TOKEN_TTL})

    @app.get("/v1/users")
    @auth_required
    def users():
        rows = db().execute("SELECT username, last_seen FROM users WHERE username != ? ORDER BY username",
                            (g.user,)).fetchall()
        now = time.time()
        return jsonify({"ok": True, "users": [
            {"username": r["username"], "last_seen": r["last_seen"],
             "online": bool(r["last_seen"] and now - r["last_seen"] < 20)} for r in rows]})

    @app.get("/v1/bundle/<username>")
    @auth_required
    def bundle(username):
        row = db().execute("SELECT identity, prekey FROM users WHERE username=?", (username,)).fetchone()
        if not row:
            return err("no such user", 404)
        out = {"ok": True, "username": username, "identity": json.loads(row["identity"]), **json.loads(row["prekey"])}
        if request.args.get("claim") == "1" and username != g.user:
            # hand out ONE one-time prekey and delete it immediately (each is used at most once)
            with claim_lock:
                k = db().execute("SELECT key_id, body FROM otpks WHERE username=? ORDER BY rowid LIMIT 1",
                                 (username,)).fetchone()
                if k:
                    db().execute("DELETE FROM otpks WHERE username=? AND key_id=?", (username, k["key_id"]))
                    db().commit()
                    out["otpk"] = json.loads(k["body"])
        return jsonify(out)

    @app.post("/v1/otpks")
    @auth_required
    def upload_otpks():
        keys = (request.get_json(silent=True) or {}).get("keys") or []
        row = db().execute("SELECT identity FROM users WHERE username=?", (g.user,)).fetchone()
        identity = json.loads(row["identity"])
        have = db().execute("SELECT COUNT(*) FROM otpks WHERE username=?", (g.user,)).fetchone()[0]
        added = 0
        for k in keys[: max(0, MAX_OTPKS_PER_USER - have)]:
            try:
                pk = k["prekey"]
                pk["id"], pk["x25519"], pk["mlkem768"]
            except (KeyError, TypeError):
                return err("malformed one-time prekey")
            if not C.verify_hybrid(identity, C.canonical({"otpk": pk}), k.get("sig") or {}):
                return err("invalid one-time prekey signature")
            db().execute("INSERT OR IGNORE INTO otpks(username, key_id, body) VALUES (?,?,?)",
                         (g.user, pk["id"], json.dumps({"prekey": pk, "sig": k["sig"]})))
            added += 1
        db().commit()
        return jsonify({"ok": True, "added": added, "available": have + added})

    @app.get("/v1/otpks/count")
    @auth_required
    def otpk_count():
        n = db().execute("SELECT COUNT(*) FROM otpks WHERE username=?", (g.user,)).fetchone()[0]
        return jsonify({"ok": True, "available": n})

    @app.post("/v1/prekey")
    @auth_required
    def rotate_prekey():
        bundle = (request.get_json(silent=True) or {}).get("bundle") or {}
        row = db().execute("SELECT identity FROM users WHERE username=?", (g.user,)).fetchone()
        if not valid_bundle(json.loads(row["identity"]), bundle):
            return err("invalid prekey signature")
        db().execute("UPDATE users SET prekey=? WHERE username=?", (json.dumps(bundle), g.user))
        db().commit()
        return jsonify({"ok": True})

    @app.post("/v1/messages")
    @auth_required
    @limited("send", 120, 60)
    def send():
        raw = request.get_data()
        if len(raw) > MAX_ENVELOPE_BYTES:
            return err("envelope too large", 413)
        env = request.get_json(silent=True) or {}
        try:
            hdr = env["header"]
            sender, rcpt, msg_id = hdr["from"], hdr["to"], hdr["id"]
            env["body"], env["wraps"], env["sig"]
        except (KeyError, TypeError):
            return err("malformed envelope")
        if sender != g.user:                       # v1 let anyone send as anyone
            return err("sender does not match authenticated user", 403)
        if not db().execute("SELECT 1 FROM users WHERE username=?", (rcpt,)).fetchone():
            return err("no such recipient", 404)
        try:
            cur = db().execute("INSERT INTO envelopes(msg_id, sender, recipient, body, received) VALUES (?,?,?,?,?)",
                               (msg_id, sender, rcpt, json.dumps(env), int(time.time())))
            db().commit()
        except sqlite3.IntegrityError:
            return err("duplicate message id", 409)
        return jsonify({"ok": True, "seq": cur.lastrowid})

    @app.get("/v1/messages")
    @auth_required
    def inbox():
        since = request.args.get("since", 0, type=int)
        db().execute("DELETE FROM envelopes WHERE received < ?", (int(time.time()) - MESSAGE_RETENTION,))
        rows = db().execute(
            "SELECT seq, body FROM envelopes WHERE seq > ? AND (recipient=? OR sender=?) ORDER BY seq LIMIT 200",
            (since, g.user, g.user)).fetchall()
        return jsonify({"ok": True, "envelopes": [{"seq": r["seq"], "envelope": json.loads(r["body"])} for r in rows]})

    @app.post("/v1/receipts")
    @auth_required
    def post_receipts():
        d = request.get_json(silent=True) or {}
        kind = d.get("kind")
        if kind not in ("delivered", "read"):
            return err("kind must be delivered|read")
        ids = [i for i in d.get("ids", []) if isinstance(i, str)][:500]
        now = int(time.time())
        for i in ids:   # only the recipient of a message can acknowledge it
            if db().execute("SELECT 1 FROM envelopes WHERE msg_id=? AND recipient=?", (i, g.user)).fetchone():
                db().execute("INSERT OR IGNORE INTO receipts VALUES (?,?,?,?)", (i, g.user, kind, now))
        db().commit()
        return jsonify({"ok": True})

    @app.get("/v1/receipts")
    @auth_required
    def get_receipts():
        rows = db().execute(
            "SELECT r.msg_id, r.kind FROM receipts r JOIN envelopes e ON e.msg_id=r.msg_id WHERE e.sender=?",
            (g.user,)).fetchall()
        out: dict[str, str] = {}
        for r in rows:
            if out.get(r["msg_id"]) != "read":
                out[r["msg_id"]] = r["kind"]
        return jsonify({"ok": True, "receipts": out})

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    return app


def main(host: str = "127.0.0.1", port: int = 5000, db_path: str = "relay.db") -> None:
    app = create_app(db_path)
    print(f"[qrypta-relay] {C.KEM_SUITE} / {C.SIG_SUITE}  listening on http://{host}:{port}")
    app.run(host=host, port=port, threaded=True, debug=False)
