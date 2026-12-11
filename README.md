# Qrypta: Post-Quantum End-to-End Encrypted Messenger

Qrypta is a chat application whose messages stay secure **even against an attacker with a future quantum computer**.
It uses the NIST post-quantum standards **ML-KEM-768 (FIPS 203, "Kyber")** and **ML-DSA-65 (FIPS 204, "Dilithium")**,
each paired with a classical algorithm in a *hybrid* design, so an attacker has to break both.


Hybrid PQ handshake, signed messages and a crypto inspector that shows exactly what the relay stores:

![qrypta dashboard](docs/screenshots/chat.png)

<p>
  <img src="docs/screenshots/unlock.png" width="49%">
  <img src="docs/screenshots/safety_number.png" width="49%">
</p>

The dashboard uses a clean white glass design with a light / dark toggle.

| Layer | Algorithm | Purpose |
|---|---|---|
| Key exchange | **X25519 + ML-KEM-768** (hybrid, X-Wing style combiner) | per-message shared key |
| Signatures | **Ed25519 + ML-DSA-65** (both must verify) | sender authenticity, anti-tamper |
| Encryption | **AES-256-GCM** | message confidentiality + integrity |
| Key derivation | **HKDF-SHA-256** | binds both secrets and the transcript |
| Data at rest | **scrypt (N=2¹⁵) + AES-256-GCM** | local encrypted key vault |

All primitives are real implementations from the `cryptography` library (OpenSSL 3.5+). Nothing is simulated.

---

## What changed from the original version

| Area | Original `quantum_chat` | Qrypta v2 |
|---|---|---|
| "Kyber" | **RSA-2048** labelled as Kyber (not quantum-safe) | **Real ML-KEM-768** + X25519 hybrid |
| Signatures | none | **ML-DSA-65 + Ed25519** on every message |
| Where crypto runs | **On the server**: browser sent the shared secret and the user's secret key to `/api/crypto/*` | **On the user's device only.** The server is a blind relay |
| Secret keys | Stored **on the server** in `chat.db` and returned at login | Never leave the device; stored in a scrypt-encrypted vault |
| Passwords | Stored **in plaintext** | Server stores none: login is a signed challenge/response |
| Impersonation | Any client could emit `message` with any `sender` | Relay binds sender to the authenticated session (403 otherwise) |
| Message delivery | Broadcast to **every** connected client | Delivered only to sender and recipient |
| MITM protection | none | Safety numbers, TOFU key pinning, key-change blocking |
| Forward secrecy | none | **Per-message**: one-time hybrid prekeys (X3DH-style), destroyed after first use, plus weekly signed-prekey rotation |
| Replay / tamper | none | Unique message IDs, AEAD + signature over header, body and key wraps |
| Metadata | exact message length visible | Padding to 256-byte buckets |
| Tests | none | 26 automated tests (crypto, protocol, attacks, forward secrecy, UI CSRF) |

---

## Architecture

```
  Browser (UI)            Qrypta client (your PC)              Relay server               Bob's client
 ┌────────────┐  HTTP   ┌──────────────────────────┐  HTTPS  ┌──────────────────┐       ┌──────────────┐
 │ index.html │ ──────▶ │ vault (scrypt+AES-GCM)    │ ──────▶ │ public keys      │ ────▶ │ verify sig   │
 │ app.js     │ ◀────── │ ML-KEM / ML-DSA / AES-GCM │ ◀────── │ opaque envelopes │ ◀──── │ decapsulate  │
 └────────────┘ 127.0.0.1└──────────────────────────┘ cipher- │ (no plaintext,   │       │ decrypt      │
                         only                         text    │  no passwords)   │       └──────────────┘
                                                      only    └──────────────────┘
```

Each message envelope looks like this:

1. A random 256-bit content key `CK` encrypts the padded message with AES-256-GCM. The header is the AAD.
2. For the recipient **and** the sender: hybrid-encapsulate to their signed prekey, giving a KEK, then AES-GCM-wrap `CK`.
   For the recipient, a **one-time prekey** claimed from the relay is also encapsulated to and mixed into the KEK. The recipient
   deletes that private key right after reading, so the message is forward-secret.
3. Sign `header ‖ body ‖ wraps` with Ed25519 **and** ML-DSA-65.

See [`docs/PROTOCOL.md`](docs/PROTOCOL.md) for the full specification and threat model.

---

## Quick start (Windows)

```bat
cd Qrypta
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

**Option A: one click.** Double-click `run_demo.bat`. It starts the relay plus two clients (ports 8101 and 8102)
and opens both in your browser. Create `alice` in one tab and `bob` in the other, then chat.

**Option B: manually** (three terminals):

```bat
python -m qrypta relay --port 5000
python -m qrypta client --data alice_data --port 8101
python -m qrypta client --data bob_data   --port 8102
```

Then open http://127.0.0.1:8101 and http://127.0.0.1:8102.

**Terminal-only walkthrough** (good for a viva):

```bat
python -m qrypta demo     :: registers 2 users, sends, shows relay ciphertext, safety numbers, tamper rejection
python -m qrypta bench    :: timings of every primitive
python -m pytest -q       :: 26 tests
```

> Requires Python 3.10+ and a recent `cryptography` (tested with 50.x, which has ML-KEM and ML-DSA built in). `pip install -r requirements.txt` installs it.

### Running across two laptops
Run the relay with `--host 0.0.0.0` on one machine. Each person runs their own client with
`--relay http://<relay-ip>:5000`. For anything beyond a LAN demo, put the relay behind HTTPS (e.g. Caddy or nginx).

---

## Features in the UI
- **Crypto inspector**: click any message to see its algorithms, ML-KEM ciphertext size, ML-DSA signature size, envelope size, prekey ID and exactly what the relay stored.
- **Safety numbers**: a 60-digit number that must match on both phones. "Mark as verified" adds a badge.
- **Key-change warning**: if a contact's identity key changes, sending is blocked until you review it.
- **Prekey rotation**: automatic every 7 days, or on demand with the button in the sidebar.
- **One-time prekeys**: 20 are published at sign-up and topped up automatically. The inspector shows when a message used one.
- Presence, delivered/read receipts, search, and per-message signature status.

## Project layout
```
qrypta/
  crypto.py     hybrid KEM, hybrid signatures, AEAD, padding, scrypt, safety numbers
  protocol.py   envelope seal / open (qrypta/2)
  keystore.py   encrypted vault, prekey rotation, TOFU contact pinning
  relay.py      blind relay server (Flask + SQLite, rate limiting, challenge auth)
  client.py     client engine (all crypto happens here)
  webapp.py     local UI server (127.0.0.1 only, CSRF + CSP + DNS-rebinding guard)
  static/       UI (no external CDNs)
  __main__.py   CLI: relay | client | demo | bench
tests/          pytest suite
docs/           protocol spec, threat model, viva notes
legacy/         original v1 code kept for comparison
```

## Honest limitations (good viva material)
- No full **Double Ratchet**. One-time prekeys give per-message forward secrecy for the recipient, but there is no
  post-compromise "healing" (a stolen device can read *future* messages until keys are rotated). If the relay runs out of
  one-time keys, messages fall back to the signed prekey (7-day forward-secrecy window). The sender's own copy is
  wrapped to the sender's signed prekey, so it follows the 7-day window.
- One device per identity; multi-device would need per-device keys.
- The relay sees metadata (who talks to whom, when). Sealed sender or mixnets would hide it.
- Not externally audited. For a production deployment use an audited stack such as Signal's PQXDH.
