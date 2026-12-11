"""
Qrypta command line.

    python -m qrypta relay  [--host 127.0.0.1] [--port 5000] [--db relay.db]
    python -m qrypta client --data alice_data --port 8101 [--relay http://127.0.0.1:5000]
    python -m qrypta demo        # self-contained terminal walkthrough (no browser needed)
    python -m qrypta bench       # timing of every primitive
"""
from __future__ import annotations

import argparse
import statistics
import tempfile
import time
from pathlib import Path

from . import crypto as C


def _demo() -> None:
    from .client import QryptaClient
    from .relay import create_app

    tmp = Path(tempfile.mkdtemp(prefix="qrypta-demo-"))
    app = create_app(str(tmp / "relay.db"))
    tc = app.test_client()

    def transport(method, path, body, headers):
        r = tc.open(path, method=method, json=body, headers=headers)
        return r.status_code, r.get_json() or {}

    line = "─" * 70
    print(f"\n{line}\n QRYPTA DEMO: hybrid post-quantum E2EE ({C.KEM_SUITE} | {C.SIG_SUITE})\n{line}")
    alice = QryptaClient.create_account(tmp / "alice.vault", "alice", "alice-password", transport)
    bob = QryptaClient.create_account(tmp / "bob.vault", "bob", "bob-password", transport)
    print(f"[1] alice registered  fingerprint {C.fingerprint(alice.vault.identity.public())}")
    print(f"    bob   registered  fingerprint {C.fingerprint(bob.vault.identity.public())}")
    print("    (passwords stayed local; relay authenticated both via signed challenge)")

    msg = alice.send_text("bob", "Meet at the library at 5. Bring the report.")
    print(f"\n[2] alice -> bob: envelope of {msg['crypto']['envelope_bytes']} bytes "
          f"(ML-KEM ct {msg['crypto']['mlkem_ciphertext_bytes']} B, ML-DSA sig {msg['crypto']['mldsa_signature_bytes']} B)")

    import sqlite3
    row = sqlite3.connect(tmp / "relay.db").execute("SELECT body FROM envelopes").fetchone()[0]
    print(f"[3] what the relay stored: {row[:110]}...")
    print(f"    plaintext visible to relay? {'library' in row}")

    bob.sync()
    print(f"\n[4] bob decrypted: \"{bob.conversation('alice')[0]['text']}\"  (signature verified)")
    sa, sb = alice.safety_number("bob")["safety_number"], bob.safety_number("alice")["safety_number"]
    print(f"[5] safety number (alice view): {sa}\n    safety number (bob view)  : {sb}\n    match: {sa == sb}")

    # tamper test
    import json
    env = json.loads(row)
    env["body"]["ct"] = env["body"]["ct"][:-4] + ("AAAA" if not env["body"]["ct"].endswith("AAAA") else "BBBB")
    from . import protocol
    try:
        protocol.open_envelope(env, "bob", bob.vault.prekeys(), alice.vault.identity.public())
        print("[6] tampered message accepted?!")
    except C.CryptoError as e:
        print(f"[6] relay tampers with ciphertext -> rejected ({e})")

    otpk_id = json.loads(row)["wraps"]["bob"].get("otpk", {}).get("prekey_id")
    print(f"[7] one-time prekey used: {otpk_id}; still in bob's vault? {otpk_id in bob.vault.otpks()}")
    try:
        protocol.open_envelope(json.loads(row), "bob", bob.vault.prekeys(), alice.vault.identity.public(),
                               my_otpks=bob.vault.otpks())
        print("    stolen vault + relay copy decrypts the old message?! (unexpected)")
    except C.CryptoError:
        print("    attacker steals bob's vault AND the relay copy -> old message is unreadable (forward secrecy)")
    print(f"{line}\n demo files: {tmp}\n{line}\n")


def _bench(n: int = 30) -> None:
    def t(fn):
        xs = []
        for _ in range(n):
            s = time.perf_counter(); fn(); xs.append((time.perf_counter() - s) * 1000)
        return statistics.median(xs)

    ident = C.IdentityKeyPair.generate()
    pk = C.PreKeyPair.generate(0)
    pub = pk.public()
    msg = b"x" * 256
    sig = ident.sign(msg)
    enc, _ = C.hybrid_encapsulate(pub, b"ctx")
    rows = [
        ("Identity keygen (Ed25519 + ML-DSA-65)", t(C.IdentityKeyPair.generate)),
        ("Prekey keygen (X25519 + ML-KEM-768)", t(lambda: C.PreKeyPair.generate(0))),
        ("Hybrid encapsulate", t(lambda: C.hybrid_encapsulate(pub, b"ctx"))),
        ("Hybrid decapsulate", t(lambda: C.hybrid_decapsulate(pk, enc, b"ctx"))),
        ("Hybrid sign", t(lambda: ident.sign(msg))),
        ("Hybrid verify", t(lambda: C.verify_hybrid(ident.public(), msg, sig))),
        ("AES-256-GCM encrypt 4 KiB", t(lambda: C.aead_encrypt(b"k" * 32, b"m" * 4096, b""))),
    ]
    print(f"\nQrypta primitive benchmark (median of {n} runs)\n" + "-" * 52)
    for name, ms in rows:
        print(f"{name:<40}{ms:>9.3f} ms")
    print()


def main() -> None:
    p = argparse.ArgumentParser(prog="qrypta", description="Post-quantum E2EE messenger")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("relay", help="run the blind relay server")
    r.add_argument("--host", default="127.0.0.1"); r.add_argument("--port", type=int, default=5000)
    r.add_argument("--db", default="relay.db")
    c = sub.add_parser("client", help="run a local client + web UI")
    c.add_argument("--data", default="qrypta_data", help="folder for this user's encrypted vault")
    c.add_argument("--port", type=int, default=8101)
    c.add_argument("--relay", default="http://127.0.0.1:5000")
    sub.add_parser("demo", help="terminal walkthrough")
    b = sub.add_parser("bench", help="benchmark primitives"); b.add_argument("-n", type=int, default=30)
    a = p.parse_args()

    if a.cmd == "relay":
        from .relay import main as run
        run(a.host, a.port, a.db)
    elif a.cmd == "client":
        from .webapp import main as run
        run(a.data, a.relay, a.port)
    elif a.cmd == "demo":
        _demo()
    else:
        _bench(a.n)


if __name__ == "__main__":
    main()
