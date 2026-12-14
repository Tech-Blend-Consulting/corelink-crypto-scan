# DEMO ONLY: deliberately weak crypto for the scanner to catch. Fake data.
import random
import requests
from Crypto.Cipher import DES

KEY = b"8bytekey"


def encrypt_card_reference(ref: bytes) -> bytes:
    cipher = DES.new(KEY, DES.MODE_ECB)
    return cipher.encrypt(ref.ljust(16, b" "))


def new_reset_token() -> str:
    reset_token = "".join(random.choice("abcdef0123456789") for _ in range(32))
    return reset_token


def call_partner(url: str) -> dict:
    return requests.get(url, verify=False, timeout=5).json()
