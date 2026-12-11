"""
Qrypta client engine -- runs on the user's own machine.

All cryptography happens here. The relay only ever receives public keys,
signatures and ciphertext. (v1 sent the shared secret AND the user's secret
key to the server over plain HTTP for every message.)
"""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable

from . import crypto as C
from . import protocol
from .keystore import OTPK_BATCH, OTPK_LOW_WATER, Vault


class RelayError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(f"{status}: {message}")
        self.status = status


Transport = Callable[[str, str, dict | None, dict], tuple[int, dict]]


def urllib_transport(base_url: str) -> Transport:
    def send(method: str, path: str, body: dict | None, headers: dict) -> tuple[int, dict]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(base_url.rstrip("/") + path, data=data, method=method,
                                     headers={"Content-Type": "application/json", **headers})
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except ValueError:
                return e.code, {"error": e.reason}
    return send


class QryptaClient:
    def __init__(self, vault: Vault, transport: Transport):
        self.vault = vault
        self._t = transport
        self.token: str | None = None
        self.bundles: dict[str, dict] = {}
        self.receipts: dict[str, str] = {}
        self.events: list[dict] = []          # security events for the UI (key changes, rejects)
        self.lock = threading.RLock()

    # --------------------------------------------------------------- transport
    def _call(self, method: str, path: str, body: dict | None = None, auth: bool = True) -> dict:
        headers = {"Authorization": f"Bearer {self.token}"} if auth and self.token else {}
        status, data = self._t(method, path, body, headers)
        if status == 401 and auth and path != "/v1/auth/verify":
            self.login()
            headers = {"Authorization": f"Bearer {self.token}"}
            status, data = self._t(method, path, body, headers)
        if status >= 400 or not data.get("ok", False):
            raise RelayError(status, data.get("error", "request failed"))
        return data

    # --------------------------------------------------------------- account
    @classmethod
    def create_account(cls, vault_path: Path, username: str, password: str, transport: Transport,
                       scrypt_n: int = C.SCRYPT_N) -> "QryptaClient":
        username = username.strip().lower()
        if Vault.exists(vault_path):
            raise FileExistsError("a vault already exists for this user on this machine")
        vault = Vault.create(vault_path, username, password, scrypt_n)
        client = cls(vault, transport)
        ident = vault.identity
        identity_pub = ident.public()
        try:
            client._call("POST", "/v1/register", {
                "username": username,
                "identity": identity_pub,
                "bundle": vault.signed_prekey_bundle(),
                "proof": ident.sign(C.canonical({"register": username, "identity": identity_pub})),
            }, auth=False)
        except Exception:
            vault_path.unlink(missing_ok=True)
            raise
        client.login()
        return client

    @classmethod
    def unlock(cls, vault_path: Path, password: str, transport: Transport) -> "QryptaClient":
        client = cls(Vault.open(vault_path, password), transport)
        client.login()
        return client

    def login(self) -> None:
        user = self.vault.username
        nonce = self._call("POST", "/v1/auth/challenge", {"username": user}, auth=False)["nonce"]
        sig = self.vault.identity.sign(C.canonical({"auth": user, "nonce": nonce, "relay": "qrypta"}))
        self.token = self._call("POST", "/v1/auth/verify",
                                {"username": user, "nonce": nonce, "signature": sig}, auth=False)["token"]
        if self.vault.maybe_rotate():
            self.publish_prekey()
        self.top_up_otpks()

    def top_up_otpks(self) -> int:
        """Keep a stock of one-time prekeys on the relay. Returns how many were uploaded."""
        if self._call("GET", "/v1/otpks/count")["available"] >= OTPK_LOW_WATER:
            return 0
        keys = self.vault.new_otpks(OTPK_BATCH)
        return self._call("POST", "/v1/otpks", {"keys": keys})["added"] if keys else 0

    def publish_prekey(self) -> None:
        self._call("POST", "/v1/prekey", {"bundle": self.vault.signed_prekey_bundle()})

    def rotate_prekey_now(self) -> dict:
        self.vault.maybe_rotate(force=True)
        self.publish_prekey()
        return self.vault.current_prekey().public()

    # --------------------------------------------------------------- directory
    def users(self) -> list[dict]:
        return self._call("GET", "/v1/users")["users"]

    def fetch_bundle(self, user: str, claim_otpk: bool = False) -> dict:
        """Fetch + authenticate a peer's prekey(s). Enforces TOFU identity pinning."""
        b = self._call("GET", f"/v1/bundle/{user}" + ("?claim=1" if claim_otpk else ""))
        if not C.verify_hybrid(b["identity"], C.canonical(b["prekey"]), b["prekey_sig"]):
            raise C.CryptoError(f"prekey signature for {user} is invalid -- possible relay tampering")
        otpk = b.get("otpk")
        if otpk and not C.verify_hybrid(b["identity"], C.canonical({"otpk": otpk.get("prekey")}), otpk.get("sig") or {}):
            self._event("rejected", user, "Relay supplied a one-time prekey with a bad signature; ignored it.")
            b.pop("otpk")
        state = self.vault.pin_contact(user, b["identity"])
        if state == "CHANGED":
            self._event("key_change", user, "Identity key changed! Verify the safety number before trusting.")
        self.bundles[user] = b
        return b

    def contact_identity(self, user: str) -> dict:
        c = self.vault.data["contacts"].get(user)
        if c is None:
            self.fetch_bundle(user)
            c = self.vault.data["contacts"][user]
        return c["identity"]

    # --------------------------------------------------------------- messaging
    def send_text(self, to: str, text: str) -> dict:
        text = text.strip()
        if not text:
            raise ValueError("empty message")
        if len(text) > protocol.MAX_TEXT_LEN:
            raise ValueError("message too long")
        bundle = self.fetch_bundle(to, claim_otpk=True)
        contact = self.vault.data["contacts"][to]
        if contact.get("changed"):
            raise C.CryptoError(f"{to}'s identity key changed. Review and accept it first.")
        me = self.vault.username
        env = protocol.seal(me, self.vault.identity, self.vault.current_prekey().public(),
                            to, bundle["prekey"], {"type": "text", "text": text},
                            recipient_otpk_pub=(bundle.get("otpk") or {}).get("prekey"))
        seq = self._call("POST", "/v1/messages", env).get("seq", 0)
        msg = {"id": env["header"]["id"], "seq": seq, "from": me, "to": to, "ts": env["header"]["ts"],
               "text": text, "crypto": protocol.describe(env), "verified_sig": True}
        with self.lock:
            self.vault.store_message(to, msg)
            self.vault.save()
        return msg

    def sync(self) -> int:
        """Pull new envelopes, verify + decrypt them. Returns number of new messages."""
        me = self.vault.username
        new = 0
        with self.lock:
            data = self._call("GET", f"/v1/messages?since={self.vault.data['cursor']}")
            prekeys = self.vault.prekeys()
            otpks = self.vault.otpks()
            for item in data["envelopes"]:
                self.vault.data["cursor"] = max(self.vault.data["cursor"], item["seq"])
                env = item["envelope"]
                hdr = env.get("header", {})
                msg_id = hdr.get("id")
                if not msg_id or self.vault.seen(msg_id):
                    continue                      # replay / already have it
                sender = hdr.get("from")
                peer = hdr.get("to") if sender == me else sender
                try:
                    sender_pub = self.vault.identity.public() if sender == me else self.contact_identity(sender)
                    opened = protocol.open_envelope(env, me, prekeys, sender_pub, my_otpks=otpks)
                except C.CryptoError as e:
                    self._event("rejected", sender or "?", f"Message rejected: {e}")
                    continue
                if opened.get("otpk_id"):
                    otpks.pop(opened["otpk_id"], None)
                    self.vault.destroy_otpk(opened["otpk_id"])     # per-message forward secrecy
                m = opened["message"]
                self.vault.store_message(peer, {
                    "id": opened["id"], "seq": item["seq"], "from": opened["from"], "to": opened["to"], "ts": opened["ts"],
                    "text": str(m.get("text", ""))[:protocol.MAX_TEXT_LEN],
                    "crypto": protocol.describe(env), "verified_sig": True})
                new += 1
            if data["envelopes"]:
                self.vault.save()
        incoming = [m["id"] for msgs in self.vault.data["messages"].values() for m in msgs if m["to"] == me]
        if incoming and new:
            self._call("POST", "/v1/receipts", {"kind": "delivered", "ids": incoming[-200:]})
            self.top_up_otpks()
        return new

    def mark_read(self, peer: str) -> None:
        ids = [m["id"] for m in self.vault.data["messages"].get(peer, []) if m["from"] == peer]
        if ids:
            self._call("POST", "/v1/receipts", {"kind": "read", "ids": ids[-200:]})

    def refresh_receipts(self) -> dict:
        self.receipts = self._call("GET", "/v1/receipts")["receipts"]
        return self.receipts

    def conversation(self, peer: str) -> list[dict]:
        out = []
        for m in self.vault.data["messages"].get(peer, []):
            m = dict(m)
            if m["from"] == self.vault.username:
                m["receipt"] = self.receipts.get(m["id"], "sent")
            out.append(m)
        return sorted(out, key=lambda m: (m["ts"], m.get("seq", 0)))

    # --------------------------------------------------------------- verification
    def safety_number(self, peer: str) -> dict:
        their = self.contact_identity(peer)
        c = self.vault.data["contacts"][peer]
        return {"peer": peer,
                "safety_number": C.safety_number(self.vault.username, self.vault.identity.public(), peer, their),
                "their_fingerprint": c["fingerprint"],
                "my_fingerprint": C.fingerprint(self.vault.identity.public()),
                "verified": c["verified"], "changed": c.get("changed", False)}

    def _event(self, kind: str, user: str, text: str) -> None:
        self.events.append({"kind": kind, "user": user, "text": text, "ts": int(time.time())})
        self.events = self.events[-50:]
