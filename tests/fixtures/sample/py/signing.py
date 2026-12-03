from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())
ed = Ed25519PrivateKey.generate()
shared = ec_key.exchange(ec.ECDH(), ec_key.public_key())
legacy = hashlib.md5(b"data")
cipher = "AES-128-GCM"
allowed = rsa.generate_private_key(65537, 2048)  # pqc-ignore
