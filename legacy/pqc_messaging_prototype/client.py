from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
import requests
from crypto_utils import *

SERVER = "http://127.0.0.1:5000"

username = input("Your username: ")

# Generate PQC keys
kyber_pub, kyber_priv = generate_kyber_keypair()
dil_pub, dil_priv = generate_dilithium_keypair()

# Register
requests.post(SERVER + "/register", json={
    "username": username,
    "kyber": kyber_pub.public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw
).hex(),

"dilithium": dil_pub.public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw
).hex()
})

print("✔ Registered")

# Send message
to_user = input("Send to: ")
msg = input("Message: ").encode()

# Fetch receiver key
resp = requests.get(SERVER + f"/key/{to_user}").json()
receiver_kyber_bytes = bytes.fromhex(resp["kyber"])
receiver_dil_bytes = bytes.fromhex(resp["dilithium"])

receiver_kyber = x25519.X25519PublicKey.from_public_bytes(receiver_kyber_bytes)
receiver_dil = ed25519.Ed25519PublicKey.from_public_bytes(receiver_dil_bytes)# Kyber key exchange
ct, secret = kyber_encapsulate(receiver_kyber)
aes_key = derive_aes_key(secret)

nonce, encrypted = encrypt_message(aes_key, msg)
signature = sign_message(dil_priv, encrypted)

requests.post(SERVER + "/send", json={
    "from": username,
    "to": to_user,
    "ct": ct.public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw
).hex(),
    "nonce": nonce.hex(),
    "cipher": encrypted.hex(),
    "sig": signature.hex()
})

print("✔ Message sent")

# Receive messages
print("\n📩 Inbox:")
msgs = requests.get(SERVER + "/receive").json()

for m in msgs:
    if m["to"] == username:
        ct_bytes = bytes.fromhex(m["ct"])
ct_bytes = bytes.fromhex(m["ct"])
ct_public = x25519.X25519PublicKey.from_public_bytes(ct_bytes)

secret = kyber_decapsulate(ct_public, kyber_priv)
aes_key = derive_aes_key(secret)

plaintext = decrypt_message(
    aes_key,
    bytes.fromhex(m["nonce"]),
    bytes.fromhex(m["cipher"])
)

print(f"From {m['from']}: {plaintext.decode()}")