"""Qrypta test suite:  python -m pytest -q"""
import json
import sqlite3
import time

import pytest

from qrypta import crypto as C
from qrypta import protocol
from qrypta.client import QryptaClient, RelayError
from qrypta.keystore import PREKEY_RETAIN_SECONDS, Vault, WrongPassword
from qrypta.relay import create_app
from qrypta.webapp import create_app as create_ui

FAST_N = 2 ** 12   # cheap scrypt for tests only


# ------------------------------------------------------------------ fixtures
@pytest.fixture
def relay(tmp_path):
    app = create_app(str(tmp_path / "relay.db"))
    tc = app.test_client()

    def transport(method, path, body, headers):
        r = tc.open(path, method=method, json=body, headers=headers)
        return r.status_code, r.get_json() or {}
    return transport, tmp_path


@pytest.fixture
def pair(relay):
    t, d = relay
    a = QryptaClient.create_account(d / "a.vault", "alice", "alice-pass", t, FAST_N)
    b = QryptaClient.create_account(d / "b.vault", "bob", "bob-pass1", t, FAST_N)
    return a, b, t, d


# ------------------------------------------------------------------ primitives
def test_hybrid_kem_roundtrip_and_context_binding():
    pk = C.PreKeyPair.generate(0)
    enc, k = C.hybrid_encapsulate(pk.public(), b"ctx")
    assert C.hybrid_decapsulate(pk, enc, b"ctx") == k
    assert C.hybrid_decapsulate(pk, enc, b"other") != k


def test_hybrid_kem_real_mlkem_sizes():
    pk = C.PreKeyPair.generate(0)
    enc, _ = C.hybrid_encapsulate(pk.public(), b"")
    assert len(C.b64d(enc["kem_ct"])) == 1088            # FIPS 203 ML-KEM-768 ciphertext
    assert len(C.b64d(pk.public()["mlkem768"])) == 1184   # ML-KEM-768 encapsulation key


def test_hybrid_signature_requires_both_halves():
    i, j = C.IdentityKeyPair.generate(), C.IdentityKeyPair.generate()
    sig = i.sign(b"m")
    assert C.verify_hybrid(i.public(), b"m", sig)
    assert not C.verify_hybrid(i.public(), b"M", sig)
    mixed = {"ed25519": sig["ed25519"], "mldsa65": j.sign(b"m")["mldsa65"]}
    assert not C.verify_hybrid(i.public(), b"m", mixed)   # PQ half forged -> reject
    assert len(C.b64d(sig["mldsa65"])) == 3309             # FIPS 204 ML-DSA-65


def test_key_export_import():
    i = C.IdentityKeyPair.generate()
    assert C.IdentityKeyPair.load(i.export()).public() == i.public()
    p = C.PreKeyPair.generate(5)
    assert C.PreKeyPair.load(p.export()).public() == p.public()


def test_padding_hides_length():
    assert len(C.pad(b"hi")) == len(C.pad(b"x" * 200)) == 256
    assert C.unpad(C.pad(b"hello")) == b"hello"


def test_safety_number_symmetric():
    a, b = C.IdentityKeyPair.generate().public(), C.IdentityKeyPair.generate().public()
    assert C.safety_number("a", a, "b", b) == C.safety_number("b", b, "a", a)
    assert len(C.safety_number("a", a, "b", b).replace(" ", "")) == 60


# ------------------------------------------------------------------ vault
def test_vault_wrong_password(tmp_path):
    Vault.create(tmp_path / "v", "u", "correct-horse", FAST_N)
    with pytest.raises(WrongPassword):
        Vault.open(tmp_path / "v", "wrong-password")
    assert b"identity" not in (tmp_path / "v").read_bytes()   # nothing in clear


def test_prekey_rotation_destroys_old_keys(tmp_path):
    v = Vault.create(tmp_path / "v", "u", "password!", FAST_N)
    first = v.current_prekey().key_id
    now = int(time.time())
    v.maybe_rotate(now, force=True)
    assert first in v.prekeys()                          # kept during grace period
    v.maybe_rotate(now + PREKEY_RETAIN_SECONDS + 10, force=True)
    assert first not in v.prekeys()                      # destroyed -> forward secrecy


# ------------------------------------------------------------------ end-to-end
def test_end_to_end_both_directions(pair):
    a, b, *_ = pair
    a.send_text("bob", "hello bob")
    assert b.sync() == 1
    b.send_text("alice", "hi alice")
    a.sync()
    assert [m["text"] for m in a.conversation("bob")] == ["hello bob", "hi alice"]


def test_relay_never_sees_plaintext_or_secrets(pair):
    a, b, t, d = pair
    a.send_text("bob", "TOP-SECRET-PAYLOAD")
    raw = (d / "relay.db").read_bytes()
    assert b"TOP-SECRET-PAYLOAD" not in raw
    assert b"alice-pass" not in raw
    cols = [r[1] for r in sqlite3.connect(d / "relay.db").execute("PRAGMA table_info(users)")]
    assert "password" not in cols and "secret_key" not in cols


def test_sender_history_readable_from_fresh_device(pair):
    a, b, t, d = pair
    a.send_text("bob", "note for later")
    a.vault.data["messages"] = {}; a.vault.data["seen"] = []; a.vault.data["cursor"] = 0
    a.sync()
    assert a.conversation("bob")[0]["text"] == "note for later"


def test_cannot_send_as_someone_else(pair):
    a, b, t, d = pair
    env = protocol.seal("bob", b.vault.identity, b.vault.current_prekey().public(),
                        "alice", a.vault.current_prekey().public(), {"type": "text", "text": "spoof"})
    with pytest.raises(RelayError) as e:
        a._call("POST", "/v1/messages", env)        # alice's token, bob's header
    assert e.value.status == 403


def test_forged_signature_rejected(pair):
    a, b, t, d = pair
    mallory = C.IdentityKeyPair.generate()
    env = protocol.seal("alice", mallory, a.vault.current_prekey().public(),
                        "bob", b.vault.current_prekey().public(), {"type": "text", "text": "evil"})
    a._call("POST", "/v1/messages", env)
    assert b.sync() == 0
    assert any(e["kind"] == "rejected" for e in b.events)


def test_tampered_ciphertext_rejected(pair):
    a, b, t, d = pair
    a.send_text("bob", "integrity")
    row = sqlite3.connect(d / "relay.db").execute("SELECT body FROM envelopes").fetchone()[0]
    env = json.loads(row)
    env["body"]["ct"] = "A" + env["body"]["ct"][1:] if env["body"]["ct"][0] != "A" else "B" + env["body"]["ct"][1:]
    with pytest.raises(C.CryptoError):
        protocol.open_envelope(env, "bob", b.vault.prekeys(), a.vault.identity.public())


def test_replay_ignored(pair):
    a, b, t, d = pair
    a.send_text("bob", "once")
    b.sync()
    b.vault.data["cursor"] = 0          # relay re-delivers everything
    assert b.sync() == 0
    assert len(b.conversation("alice")) == 1


def test_identity_change_blocks_sending(pair):
    a, b, t, d = pair
    a.send_text("bob", "first")
    a.vault.data["contacts"]["bob"]["fingerprint"] = "TAMPERED"   # simulate key swap
    with pytest.raises(C.CryptoError):
        a.send_text("bob", "second")
    a.vault.accept_new_identity("bob")
    a.send_text("bob", "after review")


def test_rotated_prekey_old_messages_still_decrypt(pair):
    a, b, *_ = pair
    a.send_text("bob", "before rotation")
    b.rotate_prekey_now()
    a.send_text("bob", "after rotation")
    b.sync()
    assert [m["text"] for m in b.conversation("alice")] == ["before rotation", "after rotation"]


def test_receipts(pair):
    a, b, *_ = pair
    a.send_text("bob", "read me")
    b.sync(); b.mark_read("alice"); a.refresh_receipts()
    assert a.conversation("bob")[0]["receipt"] == "read"


def test_register_requires_proof_of_possession(relay):
    t, d = relay
    i, other = C.IdentityKeyPair.generate(), C.IdentityKeyPair.generate()
    v = Vault.create(d / "x", "eve", "password1", FAST_N)
    status, data = t("POST", "/v1/register", {
        "username": "eve", "identity": i.public(), "bundle": v.signed_prekey_bundle(),
        "proof": other.sign(b"x")}, {})
    assert status == 400


# ------------------------------------------------------------------ local web UI
def test_web_ui_requires_csrf(relay, tmp_path):
    t, d = relay
    ui = create_ui(tmp_path / "ui", "http://relay", 8101, transport=t, scrypt_n=FAST_N)
    ui.testing = True
    c = ui.test_client()
    assert c.post("/api/create", json={"username": "zed", "password": "password1"}).status_code == 403
    token = c.get("/").get_data(as_text=True).split('name="qrypta-csrf" content="')[1].split('"')[0]
    r = c.post("/api/create", json={"username": "zed", "password": "password1"}, headers={"X-Qrypta-CSRF": token})
    assert r.status_code == 200
    assert c.get("/api/state").get_json()["username"] == "zed"
    assert "Content-Security-Policy" in c.get("/").headers


# ------------------------------------------------------------------ one-time prekeys (per-message forward secrecy)
def _relay_envelopes(d):
    return [json.loads(r[0]) for r in sqlite3.connect(d / "relay.db").execute("SELECT body FROM envelopes ORDER BY seq")]


def test_otpks_published_at_signup(pair):
    a, b, *_ = pair
    assert b._call("GET", "/v1/otpks/count")["available"] >= 8
    assert len(b.vault.otpks()) >= 8


def test_message_uses_otpk_and_is_forward_secret(pair):
    a, b, t, d = pair
    msg = a.send_text("bob", "burn after reading")
    assert msg["crypto"]["one_time_prekey"] is True
    env = _relay_envelopes(d)[-1]
    otpk_id = env["wraps"]["bob"]["otpk"]["prekey_id"]
    assert otpk_id in b.vault.otpks()
    b.sync()
    assert b.conversation("alice")[-1]["text"] == "burn after reading"
    assert otpk_id not in b.vault.otpks()               # private key destroyed after use
    # attacker later steals Bob's whole vault + the relay copy: still cannot decrypt
    with pytest.raises(C.CryptoError):
        protocol.open_envelope(env, "bob", b.vault.prekeys(), a.vault.identity.public(), my_otpks=b.vault.otpks())


def test_each_otpk_claimed_once(pair):
    a, b, *_ = pair
    ids = {a.fetch_bundle("bob", claim_otpk=True)["otpk"]["prekey"]["id"] for _ in range(5)}
    assert len(ids) == 5


def test_fallback_when_otpks_exhausted(pair):
    a, b, t, d = pair
    with sqlite3.connect(d / "relay.db") as c:
        c.execute("DELETE FROM otpks")
    msg = a.send_text("bob", "still works")
    assert msg["crypto"]["one_time_prekey"] is False
    b.sync()
    assert b.conversation("alice")[-1]["text"] == "still works"
    assert b._call("GET", "/v1/otpks/count")["available"] >= 8     # topped up again after sync


def test_relay_rejects_unsigned_otpk_upload(pair):
    a, b, *_ = pair
    fake = C.PreKeyPair.generate(0).public()
    with pytest.raises(RelayError):
        b._call("POST", "/v1/otpks", {"keys": [{"prekey": fake, "sig": C.IdentityKeyPair.generate().sign(b"x")}]})


def test_malicious_relay_cannot_inject_otpk(pair):
    a, b, t, d = pair
    evil = C.PreKeyPair.generate(0).public()
    with sqlite3.connect(d / "relay.db") as c:
        c.execute("DELETE FROM otpks")
        c.execute("INSERT INTO otpks VALUES ('bob', ?, ?)",
                  (evil["id"], json.dumps({"prekey": evil, "sig": C.IdentityKeyPair.generate().sign(b"x")})))
    msg = a.send_text("bob", "relay tried to MITM")
    assert msg["crypto"]["one_time_prekey"] is False      # forged key ignored, signed prekey used
    assert any(e["kind"] == "rejected" for e in a.events)
    b.sync()
    assert b.conversation("alice")[-1]["text"] == "relay tried to MITM"
