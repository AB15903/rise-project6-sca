#!/usr/bin/env python3
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
import base64

# ---------- RSA ----------
def rsa_generate(bits: int = 2048):
    key = RSA.generate(bits)
    return key.export_key(), key.publickey().export_key()

def rsa_load_private(pem: bytes):
    return RSA.import_key(pem)

def rsa_load_public(pem: bytes):
    return RSA.import_key(pem)

def rsa_encrypt(pub_pem: bytes, data: bytes) -> bytes:
    pub = rsa_load_public(pub_pem)
    cipher = PKCS1_OAEP.new(pub, hashAlgo=SHA256)
    return cipher.encrypt(data)

def rsa_decrypt(priv_pem: bytes, ct: bytes) -> bytes:
    priv = rsa_load_private(priv_pem)
    cipher = PKCS1_OAEP.new(priv, hashAlgo=SHA256)
    return cipher.decrypt(ct)

# ---------- AES-GCM ----------
def aes_keygen() -> bytes:
    return get_random_bytes(32)  # 256-bit

def aes_encrypt(key: bytes, nonce: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return ct, tag

def aes_decrypt(key: bytes, nonce: bytes, ct: bytes, tag: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag)

# ---------- Base64 ----------
def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("utf-8")

def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("utf-8"))
