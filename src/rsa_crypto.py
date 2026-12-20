# Dua Sameen | CMS ID: 547798 | Group 03 | CS 353 Information Security | Fall 2026
# rsa_crypto.py
# Encrypts and decrypts short messages with RSA-OAEP (SHA-256).
# Encrypt with the RECEIVER's public key, decrypt with the RECEIVER's private key.

import base64
import binascii

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

HASH_BYTES = 32  # SHA-256 output size in bytes


def oaep_padding() -> padding.OAEP:
    """RSA-OAEP with SHA-256 for both the main hash and MGF1 (RFC 8017)."""
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def max_plaintext_bytes(key_size: int) -> int:
    """Largest message RSA-OAEP-SHA256 can encrypt: key_bytes - 2*hash_bytes - 2.
    2048 -> 190, 3072 -> 318, 4096 -> 446.
    """
    return key_size // 8 - 2 * HASH_BYTES - 2


def encrypt_message(public_key: rsa.RSAPublicKey, message: str | bytes) -> str:
    """Encrypt a short message. Returns the ciphertext as Base64 text."""
    data = message.encode("utf-8") if isinstance(message, str) else message
    limit = max_plaintext_bytes(public_key.key_size)
    if len(data) > limit:
        raise ValueError(
            f"Message is {len(data)} bytes but RSA-{public_key.key_size} OAEP-SHA256 "
            f"can encrypt at most {limit} bytes. Use Hybrid Encryption (AES-256-GCM + RSA) instead."
        )
    ciphertext = public_key.encrypt(data, oaep_padding())
    return base64.b64encode(ciphertext).decode("ascii")


def decrypt_message(private_key: rsa.RSAPrivateKey, ciphertext_b64: str) -> bytes:
    """Decrypt Base64 ciphertext. Fails cleanly on a wrong key or tampered data."""
    try:
        ciphertext = base64.b64decode(ciphertext_b64, validate=True)
        return private_key.decrypt(ciphertext, oaep_padding())
    except (ValueError, binascii.Error):
        # OAEP gives one generic error on purpose, so an attacker learns nothing about why it failed.
        raise ValueError("Decryption failed: wrong private key or tampered ciphertext.")


def tamper_ciphertext(ciphertext_b64: str) -> str:
    """Attack simulation: flip one bit in the middle of the ciphertext."""
    data = bytearray(base64.b64decode(ciphertext_b64))
    data[len(data) // 2] ^= 0x01
    return base64.b64encode(bytes(data)).decode("ascii")


if __name__ == "__main__":
    # Quick self-check: python3 -m src.rsa_crypto
    from src.key_manager import create_user_keys, key_paths, load_private_key, load_public_key

    for user in ("dua", "samar", "rabia"):
        if not key_paths(user)[1].exists():
            create_user_keys(user)
    samar_public = load_public_key(key_paths("samar")[1])
    samar_private = load_private_key(key_paths("samar")[0])
    rabia_private = load_private_key(key_paths("rabia")[0])

    print("RSA-OAEP (SHA-256) self-check")
    for size in (2048, 3072, 4096):
        print(f"  Max plaintext for RSA-{size}: {max_plaintext_bytes(size)} bytes")

    message = "Group 03 test: Dua to Samar, meet at the lab at 5"
    ciphertext = encrypt_message(samar_public, message)
    print(f"  Dua encrypts for Samar: {ciphertext[:48]}...")
    print(f"  Same message again:     {encrypt_message(samar_public, message)[:48]}...  (different: OAEP is randomized)")
    print(f"  Samar decrypts:         {decrypt_message(samar_private, ciphertext).decode()}")

    for label, key, data in [
        ("Rabia decrypts with HER key", rabia_private, ciphertext),
        ("Rabia flips one bit, Samar decrypts", samar_private, tamper_ciphertext(ciphertext)),
    ]:
        try:
            decrypt_message(key, data)
            print(f"  {label}: UNEXPECTED SUCCESS")
        except ValueError as error:
            print(f"  {label}: REJECTED ({error})")

    encrypt_message(samar_public, "A" * 190)
    print("  190-byte message: encrypted OK (exactly at the limit)")
    try:
        encrypt_message(samar_public, "A" * 191)
    except ValueError as error:
        print(f"  191-byte message: REJECTED ({error})")
