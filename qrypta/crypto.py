"""
Qrypta cryptographic core.

Everything here is *real* cryptography from the `cryptography` package
(OpenSSL 3.5+ backend):

    KEM        : ML-KEM-768 (FIPS 203, "Kyber")  +  X25519      -> hybrid
    Signatures : ML-DSA-65  (FIPS 204, "Dilithium") + Ed25519   -> hybrid
    AEAD       : AES-256-GCM
    KDF        : HKDF-SHA-256 (session keys), scrypt (passwords at rest)

"Hybrid" means an attacker has to break BOTH the classical and the
post-quantum primitive. If ML-KEM turns out to have a flaw, X25519 still
protects today's traffic; if a quantum computer breaks X25519, ML-KEM still
protects it ("harvest now, decrypt later" defence).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

PROTOCOL_VERSION = "qrypta/2"
KEM_SUITE = "X25519+ML-KEM-768"
SIG_SUITE = "Ed25519+ML-DSA-65"
AEAD_SUITE = "AES-256-GCM"

_RAW = serialization.Encoding.Raw
_RAW_PUB = serialization.PublicFormat.Raw
_RAW_PRIV = serialization.PrivateFormat.Raw
_NOENC = serialization.NoEncryption()


class CryptoError(Exception):
    """Raised for any failure to decrypt / verify. Deliberately vague."""


# --------------------------------------------------------------------------
# Encoding helpers
# --------------------------------------------------------------------------
def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def canonical(obj) -> bytes:
    """Deterministic JSON encoding used for everything that gets signed/AAD'd."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def hkdf(ikm: bytes, info: bytes, length: int = 32, salt: bytes | None = None) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


# --------------------------------------------------------------------------
# Hybrid signatures  (Ed25519 + ML-DSA-65)
# --------------------------------------------------------------------------
@dataclass
class IdentityKeyPair:
    ed: ed25519.Ed25519PrivateKey
    pq: mldsa.MLDSA65PrivateKey

    @classmethod
    def generate(cls) -> "IdentityKeyPair":
        return cls(ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate())

    def public(self) -> dict:
        return {
            "ed25519": b64e(self.ed.public_key().public_bytes(_RAW, _RAW_PUB)),
            "mldsa65": b64e(self.pq.public_key().public_bytes_raw()),
        }

    def sign(self, message: bytes) -> dict:
        return {"ed25519": b64e(self.ed.sign(message)), "mldsa65": b64e(self.pq.sign(message))}

    def export(self) -> dict:
        return {
            "ed25519": b64e(self.ed.private_bytes(_RAW, _RAW_PRIV, _NOENC)),
            "mldsa65": b64e(self.pq.private_bytes_raw()),
        }

    @classmethod
    def load(cls, d: dict) -> "IdentityKeyPair":
        return cls(
            ed25519.Ed25519PrivateKey.from_private_bytes(b64d(d["ed25519"])),
            mldsa.MLDSA65PrivateKey.from_seed_bytes(b64d(d["mldsa65"])),
        )


def verify_hybrid(identity_pub: dict, message: bytes, signature: dict) -> bool:
    """Both signatures must be valid. Never short-circuits to 'classical only'."""
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(b64d(identity_pub["ed25519"])).verify(
            b64d(signature["ed25519"]), message)
        mldsa.MLDSA65PublicKey.from_public_bytes(b64d(identity_pub["mldsa65"])).verify(
            b64d(signature["mldsa65"]), message)
        return True
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return False


# --------------------------------------------------------------------------
# Hybrid KEM  (X25519 + ML-KEM-768) -- signed prekeys
# --------------------------------------------------------------------------
@dataclass
class PreKeyPair:
    key_id: str
    created: int
    x: x25519.X25519PrivateKey
    kem: mlkem.MLKEM768PrivateKey

    @classmethod
    def generate(cls, created: int) -> "PreKeyPair":
        return cls(b64e(os.urandom(8)), created,
                   x25519.X25519PrivateKey.generate(), mlkem.MLKEM768PrivateKey.generate())

    def public(self) -> dict:
        return {
            "id": self.key_id,
            "created": self.created,
            "x25519": b64e(self.x.public_key().public_bytes(_RAW, _RAW_PUB)),
            "mlkem768": b64e(self.kem.public_key().public_bytes_raw()),
        }

    def export(self) -> dict:
        return {
            "id": self.key_id, "created": self.created,
            "x25519": b64e(self.x.private_bytes(_RAW, _RAW_PRIV, _NOENC)),
            "mlkem768": b64e(self.kem.private_bytes_raw()),
        }

    @classmethod
    def load(cls, d: dict) -> "PreKeyPair":
        return cls(d["id"], d["created"],
                   x25519.X25519PrivateKey.from_private_bytes(b64d(d["x25519"])),
                   mlkem.MLKEM768PrivateKey.from_seed_bytes(b64d(d["mlkem768"])))


def _combine(ss_pq: bytes, ss_x: bytes, eph_pub: bytes, prekey_pub: dict, kem_ct: bytes, context: bytes) -> bytes:
    """X-Wing style combiner: binds both secrets AND the transcript into the key."""
    transcript = (eph_pub + b64d(prekey_pub["x25519"]) + hashlib.sha256(kem_ct).digest()
                  + prekey_pub["id"].encode() + context)
    return hkdf(ss_pq + ss_x, info=b"Qrypta-v2 hybrid KEM|" + transcript)


def hybrid_encapsulate(prekey_pub: dict, context: bytes) -> tuple[dict, bytes]:
    """Return (public encapsulation blob, 32-byte shared key)."""
    eph = x25519.X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(_RAW, _RAW_PUB)
    ss_x = eph.exchange(x25519.X25519PublicKey.from_public_bytes(b64d(prekey_pub["x25519"])))
    ss_pq, kem_ct = mlkem.MLKEM768PublicKey.from_public_bytes(b64d(prekey_pub["mlkem768"])).encapsulate()
    key = _combine(ss_pq, ss_x, eph_pub, prekey_pub, kem_ct, context)
    return {"prekey_id": prekey_pub["id"], "eph": b64e(eph_pub), "kem_ct": b64e(kem_ct)}, key


def hybrid_decapsulate(prekey: PreKeyPair, encap: dict, context: bytes) -> bytes:
    try:
        eph_pub = b64d(encap["eph"])
        kem_ct = b64d(encap["kem_ct"])
        ss_x = prekey.x.exchange(x25519.X25519PublicKey.from_public_bytes(eph_pub))
        ss_pq = prekey.kem.decapsulate(kem_ct)
    except Exception as exc:  # malformed input
        raise CryptoError("decapsulation failed") from exc
    return _combine(ss_pq, ss_x, eph_pub, prekey.public(), kem_ct, context)


# --------------------------------------------------------------------------
# AEAD + padding
# --------------------------------------------------------------------------
PAD_BLOCK = 256


def pad(data: bytes, block: int = PAD_BLOCK) -> bytes:
    """ISO/IEC 7816-4 padding to a multiple of `block` -- hides exact message length."""
    data += b"\x80"
    return data + b"\x00" * (-len(data) % block)


def unpad(data: bytes) -> bytes:
    idx = data.rstrip(b"\x00")
    if not idx.endswith(b"\x80"):
        raise CryptoError("bad padding")
    return idx[:-1]


def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> dict:
    nonce = os.urandom(12)
    return {"nonce": b64e(nonce), "ct": b64e(AESGCM(key).encrypt(nonce, plaintext, aad))}


def aead_decrypt(key: bytes, box: dict, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(b64d(box["nonce"]), b64d(box["ct"]), aad)
    except (InvalidTag, KeyError, ValueError) as exc:
        raise CryptoError("authentication failed") from exc


# --------------------------------------------------------------------------
# Password-based protection for data at rest
# --------------------------------------------------------------------------
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 15, 8, 1


def password_key(password: str, salt: bytes, n: int = SCRYPT_N) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=SCRYPT_R, p=SCRYPT_P).derive(password.encode())


def seal_with_password(password: str, plaintext: bytes, n: int = SCRYPT_N) -> dict:
    salt = os.urandom(16)
    key = password_key(password, salt, n)
    box = aead_encrypt(key, plaintext, aad=PROTOCOL_VERSION.encode())
    return {"v": 1, "kdf": "scrypt", "n": n, "r": SCRYPT_R, "p": SCRYPT_P, "salt": b64e(salt), **box}


def open_with_password(password: str, sealed: dict) -> bytes:
    key = password_key(password, b64d(sealed["salt"]), sealed.get("n", SCRYPT_N))
    return aead_decrypt(key, sealed, aad=PROTOCOL_VERSION.encode())


# --------------------------------------------------------------------------
# Fingerprints / safety numbers
# --------------------------------------------------------------------------
def fingerprint(identity_pub: dict) -> str:
    digest = hashlib.sha256(canonical(identity_pub)).hexdigest()
    return " ".join(digest[i:i + 4] for i in range(0, 32, 4)).upper()


def safety_number(user_a: str, pub_a: dict, user_b: str, pub_b: dict) -> str:
    """Signal-style 60-digit number; identical on both sides regardless of order."""
    parts = sorted([(user_a, canonical(pub_a)), (user_b, canonical(pub_b))])
    h = hashlib.sha512(b"Qrypta-safety|" + b"|".join(u.encode() + b":" + k for u, k in parts)).digest()
    digits = "".join(f"{int.from_bytes(h[i:i + 5], 'big') % 100000:05d}" for i in range(0, 60, 5))
    return " ".join(digits[i:i + 5] for i in range(0, 60, 5))


def constant_time_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())
