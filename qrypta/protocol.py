"""
Qrypta message envelope (qrypta/2).

    sender                                         relay (blind)            recipient
    ------                                         -------------            ---------
    CK  = random 256-bit content key
    body = AES-GCM(CK, pad(json(msg)), AAD=header)
    for R in {recipient, sender-self}:
        (encap_R, K_R) = HybridKEM(R.signed_prekey)       # X25519 + ML-KEM-768
        [+ HybridKEM(R.one_time_prekey) for the recipient, if one was claimed]
        wrap_R = AES-GCM(K_R, CK, AAD=header||R)
    sig = Ed25519+ML-DSA-65 sign(header || body || wraps)
    ------------------------- envelope ----------------------->  stores & forwards
                                                                ---- envelope ---->
                                                                verify sig (pinned id)
                                                                K = decap(own prekey)
                                                                CK = unwrap, body = open

The sender wraps CK for *itself* too, so its own history is readable on any
device that holds its keys -- without the server ever seeing a key.
"""
from __future__ import annotations

import json
import os
import time

from . import crypto as C

MAX_CLOCK_SKEW = 10 * 60          # seconds a message timestamp may be in the future
MAX_TEXT_LEN = 8000


def _header(sender: str, recipient: str, msg_id: str, ts: int) -> dict:
    return {"v": C.PROTOCOL_VERSION, "suite": [C.KEM_SUITE, C.SIG_SUITE, C.AEAD_SUITE],
            "from": sender, "to": recipient, "id": msg_id, "ts": ts}


def _signed_part(env: dict) -> bytes:
    return C.canonical({k: env[k] for k in ("header", "body", "wraps")})


def seal(sender: str, sender_identity: C.IdentityKeyPair, sender_prekey_pub: dict,
         recipient: str, recipient_prekey_pub: dict, message: dict, ts: int | None = None,
         recipient_otpk_pub: dict | None = None) -> dict:
    """`recipient_otpk_pub`: optional one-time prekey (already signature-checked by the caller).
    Its key is combined with the signed-prekey key, so the recipient deleting the one-time
    private key after reading gives per-message forward secrecy (X3DH-style)."""
    ts = int(ts if ts is not None else time.time())
    msg_id = C.b64e(os.urandom(16))
    header = _header(sender, recipient, msg_id, ts)
    aad = C.canonical(header)

    content_key = os.urandom(32)
    body = C.aead_encrypt(content_key, C.pad(C.canonical(message)), aad)

    wraps = {}
    for who, prekey in ((recipient, recipient_prekey_pub), (sender, sender_prekey_pub)):
        if who in wraps:            # note-to-self
            continue
        ctx = aad + b"|" + who.encode()
        encap, kek = C.hybrid_encapsulate(prekey, ctx)
        wrap = {"encap": encap}
        if who == recipient and recipient_otpk_pub is not None and recipient != sender:
            otp_encap, k2 = C.hybrid_encapsulate(recipient_otpk_pub, ctx + b"|otpk")
            kek = C.hkdf(kek + k2, info=b"Qrypta-v2 spk+otpk")
            wrap["otpk"] = otp_encap
        wrap["key"] = C.aead_encrypt(kek, content_key, ctx)
        wraps[who] = wrap

    env = {"header": header, "body": body, "wraps": wraps}
    env["sig"] = sender_identity.sign(_signed_part(env))
    return env


def open_envelope(env: dict, me: str, my_prekeys: dict, sender_identity_pub: dict,
                  now: int | None = None, my_otpks: dict | None = None) -> dict:
    """Verify + decrypt. `my_prekeys` / `my_otpks` map key_id -> PreKeyPair. Raises CryptoError.
    The result's 'otpk_id' tells the caller which one-time key to destroy."""
    now = int(now if now is not None else time.time())
    try:
        header = env["header"]
        if header["v"] != C.PROTOCOL_VERSION:
            raise C.CryptoError("unsupported protocol version")
        if me not in (header["to"], header["from"]):
            raise C.CryptoError("not addressed to me")
        if header["ts"] > now + MAX_CLOCK_SKEW:
            raise C.CryptoError("timestamp in the future")
        if not C.verify_hybrid(sender_identity_pub, _signed_part(env), env["sig"]):
            raise C.CryptoError("signature invalid")

        aad = C.canonical(header)
        wrap = env["wraps"][me]
        prekey = my_prekeys.get(wrap["encap"]["prekey_id"])
        if prekey is None:
            raise C.CryptoError("prekey expired or unknown")
        ctx = aad + b"|" + me.encode()
        kek = C.hybrid_decapsulate(prekey, wrap["encap"], ctx)
        otpk_id = None
        if "otpk" in wrap:
            otpk_id = wrap["otpk"]["prekey_id"]
            otpk = (my_otpks or {}).get(otpk_id)
            if otpk is None:
                raise C.CryptoError("one-time prekey already used or destroyed")
            k2 = C.hybrid_decapsulate(otpk, wrap["otpk"], ctx + b"|otpk")
            kek = C.hkdf(kek + k2, info=b"Qrypta-v2 spk+otpk")
        content_key = C.aead_decrypt(kek, wrap["key"], ctx)
        message = json.loads(C.unpad(C.aead_decrypt(content_key, env["body"], aad)))
    except C.CryptoError:
        raise
    except Exception as exc:
        raise C.CryptoError("malformed envelope") from exc
    return {"id": header["id"], "from": header["from"], "to": header["to"], "ts": header["ts"],
            "message": message, "size": len(C.canonical(env)), "otpk_id": otpk_id}


def describe(env: dict) -> dict:
    """Human-readable crypto summary for the UI's inspector panel."""
    w = next(iter(env["wraps"].values()))
    return {
        "protocol": env["header"]["v"],
        "suites": env["header"]["suite"],
        "envelope_bytes": len(C.canonical(env)),
        "mlkem_ciphertext_bytes": len(C.b64d(w["encap"]["kem_ct"])),
        "mldsa_signature_bytes": len(C.b64d(env["sig"]["mldsa65"])),
        "prekey_id": w["encap"]["prekey_id"],
        "one_time_prekey": any("otpk" in x for x in env["wraps"].values()),
        "body_preview": env["body"]["ct"][:48] + "...",
    }
