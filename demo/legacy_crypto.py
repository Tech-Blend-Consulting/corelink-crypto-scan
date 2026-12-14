# DEMO ONLY: the same functions, fixed. Fake data.
import os
import secrets

import requests
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY = AESGCM.generate_key(bit_length=256)


def encrypt_card_reference(ref: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(KEY).encrypt(nonce, ref, None)


def new_reset_token() -> str:
    return secrets.token_hex(16)


def call_partner(url: str) -> dict:
    return requests.get(url, timeout=5).json()
