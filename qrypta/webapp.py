"""
Local Qrypta app: a tiny web server bound to 127.0.0.1 that serves the chat
UI and holds the unlocked vault in memory. Your browser talks only to THIS
process; this process talks to the relay with ciphertext only.

Run:  python -m qrypta client --user-dir ./alice --port 8101 --relay http://127.0.0.1:5000
"""
from __future__ import annotations

import secrets
import threading
import time
from pathlib import Path

from flask import Flask, abort, jsonify, request, send_from_directory

from . import crypto as C
from .client import QryptaClient, RelayError, urllib_transport
from .keystore import Vault, WrongPassword

STATIC = Path(__file__).parent / "static"


def create_app(data_dir: Path, relay_url: str, port: int, transport=None, scrypt_n: int = C.SCRYPT_N) -> Flask:
    app = Flask(__name__, static_folder=None)
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    transport = transport or urllib_transport(relay_url)
    csrf = secrets.token_urlsafe(24)
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    state: dict = {"client": None, "stop": threading.Event(), "last_error": None}

    def vault_path(user: str) -> Path:
        return data_dir / f"{user}.vault"

    def client() -> QryptaClient:
        c = state["client"]
        if c is None:
            abort(401)
        return c

    def sync_loop(stop: threading.Event):
        while not stop.wait(1.5):
            c = state["client"]
            if c is None:
                return
            try:
                c.sync()
                c.refresh_receipts()
                state["last_error"] = None
            except Exception as e:           # relay down etc. -- keep going
                state["last_error"] = str(e)

    def start(c: QryptaClient):
        state["stop"].set()
        state["client"] = c
        state["stop"] = threading.Event()
        threading.Thread(target=sync_loop, args=(state["stop"],), daemon=True).start()

    @app.before_request
    def guard():
        # DNS-rebinding + CSRF protection for a localhost app
        if request.host not in allowed_hosts and not app.testing:
            abort(403)
        if request.method == "POST" and request.headers.get("X-Qrypta-CSRF") != csrf:
            abort(403)

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'")
        return resp

    @app.errorhandler(RelayError)
    def relay_err(e: RelayError):
        return jsonify({"ok": False, "error": str(e)}), 502 if e.status >= 500 else 400

    @app.errorhandler(C.CryptoError)
    def crypto_err(e):
        return jsonify({"ok": False, "error": str(e)}), 409

    @app.errorhandler(401)
    def locked(_e):
        return jsonify({"ok": False, "error": "vault locked"}), 401

    # ---------------------------------------------------------------- pages
    @app.get("/")
    def index():
        html = (STATIC / "index.html").read_text(encoding="utf-8")
        return html.replace("{{CSRF}}", csrf)

    @app.get("/static/<path:name>")
    def static_files(name):
        return send_from_directory(STATIC, name)

    # ---------------------------------------------------------------- session
    @app.get("/api/state")
    def api_state():
        c = state["client"]
        vaults = sorted(p.stem for p in data_dir.glob("*.vault"))
        if c is None:
            return jsonify({"ok": True, "unlocked": False, "local_identities": vaults, "relay": relay_url})
        ident = c.vault.identity.public()
        return jsonify({"ok": True, "unlocked": True, "username": c.vault.username, "relay": relay_url,
                        "fingerprint": C.fingerprint(ident), "prekey": c.vault.current_prekey().public()["id"],
                        "suites": [C.KEM_SUITE, C.SIG_SUITE, C.AEAD_SUITE], "relay_error": state["last_error"],
                        "local_identities": vaults})

    @app.post("/api/create")
    def api_create():
        d = request.get_json(force=True)
        user, pw = d.get("username", "").strip().lower(), d.get("password", "")
        if len(pw) < 8:
            return jsonify({"ok": False, "error": "Password must be at least 8 characters."}), 400
        try:
            c = QryptaClient.create_account(vault_path(user), user, pw, transport, scrypt_n)
        except FileExistsError as e:
            return jsonify({"ok": False, "error": str(e)}), 409
        start(c)
        return jsonify({"ok": True, "username": user})

    @app.post("/api/unlock")
    def api_unlock():
        d = request.get_json(force=True)
        user, pw = d.get("username", "").strip().lower(), d.get("password", "")
        if not Vault.exists(vault_path(user)):
            return jsonify({"ok": False, "error": "No identity for that user on this device. Create one."}), 404
        try:
            c = QryptaClient.unlock(vault_path(user), pw, transport)
        except WrongPassword:
            time.sleep(0.5)
            return jsonify({"ok": False, "error": "Wrong password."}), 401
        start(c)
        return jsonify({"ok": True, "username": user})

    @app.post("/api/lock")
    def api_lock():
        state["stop"].set()
        state["client"] = None
        return jsonify({"ok": True})

    # ---------------------------------------------------------------- chat
    @app.get("/api/contacts")
    def api_contacts():
        c = client()
        pinned = c.vault.data["contacts"]
        out = []
        for u in c.users():
            p = pinned.get(u["username"], {})
            msgs = c.vault.data["messages"].get(u["username"], [])
            out.append({**u, "verified": p.get("verified", False), "changed": p.get("changed", False),
                        "last": msgs[-1]["text"][:60] if msgs else "", "last_ts": msgs[-1]["ts"] if msgs else 0})
        return jsonify({"ok": True, "contacts": out, "events": c.events[-10:]})

    @app.get("/api/conversation/<peer>")
    def api_conversation(peer):
        c = client()
        if request.args.get("read") == "1":
            try:
                c.mark_read(peer)
            except RelayError:
                pass
        return jsonify({"ok": True, "messages": c.conversation(peer)})

    @app.post("/api/send")
    def api_send():
        d = request.get_json(force=True)
        msg = client().send_text(d.get("to", ""), d.get("text", ""))
        return jsonify({"ok": True, "message": msg})

    @app.get("/api/safety/<peer>")
    def api_safety(peer):
        return jsonify({"ok": True, **client().safety_number(peer)})

    @app.post("/api/verify/<peer>")
    def api_verify(peer):
        client().vault.mark_verified(peer, bool(request.get_json(force=True).get("verified", True)))
        return jsonify({"ok": True})

    @app.post("/api/accept-key/<peer>")
    def api_accept(peer):
        client().vault.accept_new_identity(peer)
        return jsonify({"ok": True})

    @app.post("/api/rotate")
    def api_rotate():
        return jsonify({"ok": True, "prekey": client().rotate_prekey_now()})

    return app


def main(data_dir: str, relay: str, port: int) -> None:
    app = create_app(Path(data_dir), relay, port)
    print(f"[qrypta] open http://127.0.0.1:{port}  (relay: {relay}, vaults in {Path(data_dir).resolve()})")
    app.run(host="127.0.0.1", port=port, threaded=True, debug=False)
