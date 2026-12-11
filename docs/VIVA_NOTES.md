# Qrypta: Viva Notes

## 30-second pitch
Qrypta is an end-to-end encrypted messenger that stays secure against a future quantum computer. It uses the two
NIST post-quantum standards, **ML-KEM-768** (FIPS 203, "Kyber") for key exchange and **ML-DSA-65** (FIPS 204,
"Dilithium") for signatures. Each is paired with a classical algorithm (X25519 / Ed25519) in a **hybrid** design.
All crypto runs on the user's device. The server is a blind relay that only ever stores ciphertext, and one-time
prekeys give every message forward secrecy.

## The problem in one line
"Harvest now, decrypt later": an adversary can record today's RSA/ECC-encrypted traffic and decrypt it once a large
quantum computer exists (Shor's algorithm). Long-lived secrets need post-quantum protection **now**.

## Demo script (5 minutes)
1. `python -m qrypta demo` in a terminal. Walk through all 7 steps:
   registration → envelope sizes → what the relay stores (gibberish) → decrypt → matching safety numbers →
   tamper rejected → forward secrecy (a stolen vault can't read old messages).
2. Double-click `run_demo.bat`. Create `alice` in one tab and `bob` in the other, then send a message.
3. Click a message to open the **crypto inspector**: 1088-byte ML-KEM ciphertext, 3309-byte ML-DSA signature,
   one-time prekey used.
4. Click **Verify safety number** and show that both tabs display the same 60 digits.
5. Run `python -m pytest -q` to show the 26 tests passing.

## Numbers to remember
| Item | Value |
|---|---|
| ML-KEM-768 public key / ciphertext | 1184 B / 1088 B |
| ML-DSA-65 signature | 3309 B |
| Security level | NIST category 3 (≈ AES-192) |
| Typical envelope (short text) | ≈ 10 KB (two KEM wraps + hybrid signature + padding) |
| Padding bucket | 256 B (hides exact message length) |
| Vault KDF | scrypt N=2¹⁵, r=8, p=1 |
| Signed prekey rotation | 7 days; old private keys kept 30 days, then destroyed |
| One-time prekeys | 20 per batch, top-up below 8, max 100 on the relay |

## Likely questions and answers

**Q: Why hybrid, and not just ML-KEM?**
ML-KEM is new: its implementations are young and side-channel or parameter issues could still surface. Hybrid means an
attacker must break **both** X25519 and ML-KEM-768. This is the approach used by Signal (PQXDH), Apple (PQ3),
Chrome/Cloudflare TLS (X25519MLKEM768) and recommended by ANSSI and BSI.

**Q: How are the two shared secrets combined?**
HKDF-SHA-256 over `ss_pq ‖ ss_x`, with the transcript (ephemeral public key, prekey, hash of the KEM ciphertext, prekey ID,
context) in the `info`. This is an X-Wing-style combiner. Including the transcript prevents an attacker from mixing
ciphertexts between sessions.

**Q: What does the server know?**
Usernames, public keys, who messages whom and when, and the envelope size (padded). It does **not** know passwords,
private keys, shared secrets or message content. Login is a signed challenge, so there are no passwords on the server.

**Q: What stops the server from swapping Bob's key (man in the middle)?**
1. Every prekey is signed by Bob's identity key, and clients verify it.
2. Identity keys are pinned on first use (TOFU). A change blocks sending until the user reviews it.
3. Users can compare the 60-digit **safety number** out of band. A forged one-time prekey is ignored (there's a test for this).

**Q: What is forward secrecy, and how does Qrypta get it?**
Stealing today's keys must not reveal yesterday's messages. Each message to Bob also encapsulates to a **one-time
prekey** that the relay hands out exactly once. Bob deletes its private half right after decrypting. A test steals Bob's
whole vault plus the relay copy and shows the old message can't be decrypted.

**Q: Then why not the Double Ratchet?**
One-time prekeys give per-message forward secrecy for delivery. What's missing is **post-compromise security**
(healing after a device is stolen), which a ratchet provides. That's the main future-work item (e.g. Signal's SPQR / ML-KEM triple ratchet).

**Q: Why does the sender also wrap the key for themselves?**
So the sender can read their own history on a re-installed client without the server holding any key.
That copy uses the sender's signed prekey, so it has the 7-day forward-secrecy window.

**Q: Why AES-256 and not AES-128?**
Grover's algorithm halves symmetric security against a quantum attacker. AES-256 keeps about 128-bit post-quantum security.

**Q: How is the local vault protected?**
scrypt is memory-hard, which makes GPU and ASIC password guessing expensive. AES-256-GCM provides confidentiality and integrity,
and an atomic file replace prevents corruption. A wrong password is detected by the GCM tag.

**Q: Web-security controls on the local client?**
It binds to 127.0.0.1 only, checks the Host header (DNS-rebinding defence), requires a CSRF token on every POST,
sends a strict Content-Security-Policy, and renders all user strings with `textContent` (no XSS).

**Q: What was wrong with version 1?**
It labelled RSA-2048 as "Kyber". The server performed all crypto and received the shared secret and the user's
secret key. Passwords were stored in plaintext, any client could send as anyone, and every message was broadcast to all clients.

**Q: Limitations?**
No ratchet (post-compromise security), single device per identity, metadata is visible to the relay, and the code is not
externally audited.

## Viva demo checklist
- [ ] `pip install -r requirements.txt` done beforehand (no internet needed afterwards)
- [ ] Delete `alice_data`, `bob_data` and `relay.db` for a clean demo
- [ ] Have `docs/PROTOCOL.md` open for the diagram
- [ ] Have `legacy/quantum_chat_v1/pqc.py` open to show the RSA "Kyber"
