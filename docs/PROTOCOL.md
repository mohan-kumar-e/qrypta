# Qrypta Protocol `qrypta/2`: Specification & Threat Model

## 1. Keys

| Key | Algorithm | Lifetime | Where stored |
|---|---|---|---|
| Identity key `IK` | Ed25519 + ML-DSA-65 | permanent | device vault (private), relay (public) |
| Signed prekey `SPK` | X25519 + ML-KEM-768 | rotated every 7 days; private part kept 30 days, then destroyed | device vault / relay |
| One-time prekey `OPK` | X25519 + ML-KEM-768 | **single use**; relay hands each out once; private part deleted after first decryption | device vault / relay (public, signed) |
| Content key `CK` | 256-bit random | one message | never stored |
| Vault key | scrypt(password, salt, N=2¹⁵, r=8, p=1) | per save | never stored |

`SPK_pub` is published together with `Sig_IK(SPK_pub)`. Clients reject any prekey whose hybrid signature fails.

## 2. Registration & authentication
1. The client generates `IK` and `SPK` locally and sends `{username, IK_pub, SPK_pub, Sig_IK(SPK_pub), Sig_IK("register"‖username‖IK_pub)}`.
   The last signature is proof of possession.
2. Login: `POST /v1/auth/challenge` returns a 32-byte nonce. The client returns `Sig_IK({"auth":user,"nonce":n,"relay":"qrypta"})`.
   The relay verifies **both** signatures and issues a random bearer token. It stores only its SHA-256, with a 12 h TTL.
3. No password is ever sent to the relay.

## 3. Hybrid KEM (X-Wing-style combiner)
```
eph       ← X25519.generate()
ss_x      ← X25519(eph, SPK.x25519)
(ss_pq,c) ← ML-KEM-768.Encaps(SPK.mlkem768)
K         ← HKDF-SHA256(ikm = ss_pq ‖ ss_x,
                        info = "Qrypta-v2 hybrid KEM|" ‖ eph_pub ‖ SPK.x25519 ‖ SHA256(c) ‖ SPK.id ‖ context)
```
`K` is secure if **either** ML-KEM-768 **or** X25519 is secure. Including the transcript prevents ciphertext-mixing attacks.

## 4. Message envelope
```
header = {v, suite, from, to, id = 128-bit random, ts}
body   = AES-256-GCM(CK, pad256(json(message)), AAD = canonical(header))
for R in {to, from}:
    (encap_R, K_R) = HybridKEM(SPK_R, context = header ‖ R)
    wrap_R = AES-256-GCM(K_R, CK, AAD = header ‖ R)
sig    = Ed25519.sign ‖ ML-DSA-65.sign  over canonical({header, body, wraps})
```

### 4a. One-time prekeys (per-message forward secrecy)
Each user uploads batches of 20 `OPK_pub` values, each signed with `IK` (`Sig_IK({"otpk": OPK_pub})`). When sending, the client calls
`GET /v1/bundle/<user>?claim=1`. The relay atomically returns **and deletes** one OPK. The client checks its signature and ignores
it if forged, so a malicious relay cannot substitute its own key. The recipient's wrap key becomes:
```
K_spk  = HybridKEM(SPK)            (authenticated, medium-term)
K_opk  = HybridKEM(OPK)            (single use)
KEK    = HKDF(K_spk ‖ K_opk, "Qrypta-v2 spk+otpk")
```
After decrypting, the recipient erases `OPK_priv`. A later compromise of the device and the relay copy cannot recover `K_opk`.
The client tops up automatically when fewer than 8 remain. If none are left, it falls back to `SPK` only.

## 5. Receiving
1. Reject a duplicate `id` (replay) or a `ts` more than 10 minutes in the future.
2. Verify the hybrid signature against the **pinned** identity of `from` (TOFU). A changed identity raises a warning and blocks sending.
3. Decapsulate with the prekey matching `encap.prekey_id`, unwrap `CK`, decrypt and remove padding.

## 6. Threat model

| Adversary | Protection |
|---|---|
| Passive network attacker / future quantum computer recording traffic | Hybrid ML-KEM-768 KEM; AES-256 (Grover leaves ~128-bit security) |
| Malicious or compromised relay reading messages | Relay holds only public keys and ciphertext |
| Relay substituting keys (MITM) | Prekeys signed by IK; TOFU pinning; safety-number verification |
| Relay or attacker modifying or forging messages | AEAD + hybrid signature over the whole envelope |
| Replay of old envelopes | Unique message IDs tracked in the vault |
| Stolen relay database | No passwords, no private keys, no plaintext |
| Stolen laptop (powered off) | Vault encrypted with scrypt + AES-256-GCM |
| Later compromise of device keys | One-time prekeys destroyed after use: already-read messages stay unreadable from the relay copy. Signed-prekey-only messages: 30-day window |
| Malicious web page attacking the local client | CSRF token, strict CSP, Host-header check (DNS rebinding), 127.0.0.1 binding |

**Out of scope:** malware on an unlocked device, metadata analysis (who and when), traffic-volume analysis.

## 7. Comparison with production protocols
- **Signal PQXDH** (2023) uses X25519 + Kyber-1024 for the initial handshake, then the Double Ratchet. Qrypta uses the same hybrid idea
  for every message, but without a per-message ratchet.
- **Apple iMessage PQ3** (2024) adds periodic Kyber re-keying, similar in spirit to Qrypta's prekey rotation.
- Future work: an ML-KEM-based ratchet (e.g. Signal's SPQR / triple ratchet), sealed sender, and multi-device support.
