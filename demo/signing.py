# DEMO ONLY: classical signing keys, listed by the post-quantum inventory.
from cryptography.hazmat.primitives.asymmetric import ec, rsa

signing_key = ec.generate_private_key(ec.SECP256R1())
legacy_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
