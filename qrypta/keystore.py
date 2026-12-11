"""
Local encrypted vault.

All private keys, pinned contact identities, replay-protection state and the
decrypted message history live in ONE file, sealed with scrypt + AES-256-GCM
under the user's password. The relay server never receives the password or
any private key (contrast with v1, which stored both on the server).
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from pathlib import Path

from . import crypto as C

PREKEY_ROTATE_SECONDS = 7 * 24 * 3600      # publish a new signed prekey weekly
PREKEY_RETAIN_SECONDS = 30 * 24 * 3600     # keep old private prekeys 30 days, then destroy (forward secrecy)
SEEN_IDS_LIMIT = 20000
OTPK_BATCH = 20                            # one-time prekeys published per top-up
OTPK_LOW_WATER = 8                         # top up when the relay holds fewer than this
OTPK_MAX_LOCAL = 200


class WrongPassword(Exception):
    pass


class Vault:
    def __init__(self, path: Path, password: str, data: dict, scrypt_n: int = C.SCRYPT_N):
        self.path = Path(path)
        self._password = password
        self._n = scrypt_n
        self.data = data
        self.lock = threading.RLock()

    # ------------------------------------------------------------ lifecycle
    @classmethod
    def exists(cls, path: Path) -> bool:
        return Path(path).is_file()

    @classmethod
    def create(cls, path: Path, username: str, password: str, scrypt_n: int = C.SCRYPT_N) -> "Vault":
        if len(password) < 8:
            raise ValueError("password must be at least 8 characters")
        now = int(time.time())
        data = {
            "username": username,
            "identity": C.IdentityKeyPair.generate().export(),
            "prekeys": [C.PreKeyPair.generate(now).export()],
            "otpks": {},             # one-time prekeys: id -> private export (deleted after first use)
            "contacts": {},          # username -> {identity, fingerprint, verified, first_seen, changed}
            "seen": [],              # replay protection
            "messages": {},          # peer -> [msg, ...]
            "cursor": 0,             # relay sequence cursor
            "created": now,
        }
        v = cls(path, password, data, scrypt_n)
        v.save()
        return v

    @classmethod
    def open(cls, path: Path, password: str) -> "Vault":
        sealed = json.loads(Path(path).read_text())
        try:
            data = json.loads(C.open_with_password(password, sealed))
        except C.CryptoError as exc:
            raise WrongPassword("wrong password or corrupted vault") from exc
        return cls(path, password, data, sealed.get("n", C.SCRYPT_N))

    def save(self) -> None:
        with self.lock:
            sealed = C.seal_with_password(self._password, C.canonical(self.data), self._n)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=".vault-")
            with os.fdopen(fd, "w") as fh:
                json.dump(sealed, fh)
            os.replace(tmp, self.path)      # atomic on Windows and POSIX

    # ------------------------------------------------------------ keys
    @property
    def username(self) -> str:
        return self.data["username"]

    @property
    def identity(self) -> C.IdentityKeyPair:
        return C.IdentityKeyPair.load(self.data["identity"])

    def prekeys(self) -> dict:
        return {p["id"]: C.PreKeyPair.load(p) for p in self.data["prekeys"]}

    def current_prekey(self) -> C.PreKeyPair:
        return C.PreKeyPair.load(max(self.data["prekeys"], key=lambda p: p["created"]))

    def signed_prekey_bundle(self) -> dict:
        pk = self.current_prekey().public()
        return {"prekey": pk, "prekey_sig": self.identity.sign(C.canonical(pk))}

    def maybe_rotate(self, now: int | None = None, force: bool = False) -> bool:
        """Rotate weekly; destroy private prekeys older than the retention window."""
        now = int(now or time.time())
        with self.lock:
            rotated = False
            if force or now - self.current_prekey().created >= PREKEY_ROTATE_SECONDS:
                self.data["prekeys"].append(C.PreKeyPair.generate(now).export())
                rotated = True
            newest = max(p["created"] for p in self.data["prekeys"])
            self.data["prekeys"] = [p for p in self.data["prekeys"]
                                    if p["created"] == newest or now - p["created"] < PREKEY_RETAIN_SECONDS]
            if rotated:
                self.save()
            return rotated

    # ------------------------------------------------------------ one-time prekeys
    def otpks(self) -> dict:
        return {k: C.PreKeyPair.load(v) for k, v in self.data.setdefault("otpks", {}).items()}

    def new_otpks(self, n: int = OTPK_BATCH) -> list[dict]:
        """Generate n one-time prekeys; returns their signed public halves for upload."""
        now = int(time.time())
        ident = self.identity
        out = []
        with self.lock:
            store = self.data.setdefault("otpks", {})
            n = max(0, min(n, OTPK_MAX_LOCAL - len(store)))
            for _ in range(n):
                k = C.PreKeyPair.generate(now)
                store[k.key_id] = k.export()
                pub = k.public()
                out.append({"prekey": pub, "sig": ident.sign(C.canonical({"otpk": pub}))})
            self.save()
        return out

    def destroy_otpk(self, key_id: str) -> None:
        """Forward secrecy: once used, the private one-time key is erased from the vault."""
        with self.lock:
            if self.data.setdefault("otpks", {}).pop(key_id, None) is not None:
                self.save()

    # ------------------------------------------------------------ contacts (TOFU pinning)
    def pin_contact(self, user: str, identity_pub: dict) -> str:
        """Returns 'new', 'same' or 'CHANGED'. A changed key is NOT silently accepted."""
        with self.lock:
            fp = C.fingerprint(identity_pub)
            known = self.data["contacts"].get(user)
            if known is None:
                self.data["contacts"][user] = {"identity": identity_pub, "fingerprint": fp,
                                               "verified": False, "first_seen": int(time.time()),
                                               "changed": False}
                self.save()
                return "new"
            if known["fingerprint"] == fp:
                return "same"
            known["changed"] = True
            known["pending_identity"] = identity_pub
            self.save()
            return "CHANGED"

    def accept_new_identity(self, user: str) -> None:
        with self.lock:
            c = self.data["contacts"][user]
            if "pending_identity" in c:
                c["identity"] = c.pop("pending_identity")
                c["fingerprint"] = C.fingerprint(c["identity"])
            c["changed"] = False
            c["verified"] = False
            self.save()

    def mark_verified(self, user: str, verified: bool = True) -> None:
        with self.lock:
            self.data["contacts"][user]["verified"] = verified
            self.save()

    # ------------------------------------------------------------ messages
    def seen(self, msg_id: str) -> bool:
        return msg_id in self.data["seen"]

    def store_message(self, peer: str, msg: dict) -> None:
        with self.lock:
            self.data["seen"].append(msg["id"])
            self.data["seen"] = self.data["seen"][-SEEN_IDS_LIMIT:]
            self.data["messages"].setdefault(peer, []).append(msg)
