import os
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


# -------- KEY GENERATION --------

def generate_kyber_keypair():  # simulated PQC
    private_key = x25519.X25519PrivateKey.generate()
    public_key = private_key.public_key()
    return public_key, private_key


def generate_dilithium_keypair():  # simulated signature
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    return public_key, private_key


# -------- KEY EXCHANGE --------

def kyber_encapsulate(receiver_public_key):
    ephemeral_private = x25519.X25519PrivateKey.generate()
    shared_secret = ephemeral_private.exchange(receiver_public_key)
    ciphertext = ephemeral_private.public_key()
    return ciphertext, shared_secret


def kyber_decapsulate(ciphertext_public, private_key):
    return private_key.exchange(ciphertext_public)


# -------- AES ENCRYPTION --------

def derive_aes_key(shared_secret):
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"secure-chat",
    )
    return hkdf.derive(shared_secret)


def encrypt_message(key, data):
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, data, None)
    return nonce, ciphertext


def decrypt_message(key, nonce, ciphertext):
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, None)


# -------- DIGITAL SIGNATURE --------

def sign_message(private_key, message):
    return private_key.sign(message)


def verify_signature(public_key, message, signature):
    try:
        public_key.verify(signature, message)
        return True
    except:
        return False