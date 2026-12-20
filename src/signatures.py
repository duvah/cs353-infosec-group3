# Dua Sameen | CMS ID: 547798 | Group 03 | CS 353 Information Security | Fall 2026
# signatures.py
# Digital signatures with RSA-PSS (SHA-256).
# Sign with the SENDER's private key, verify with the SENDER's public key.

import base64
import binascii

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def pss_padding() -> padding.PSS:
    """RSA-PSS with SHA-256 MGF1 and the maximum random salt length (RFC 8017)."""
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )


def to_bytes(data: str | bytes) -> bytes:
    return data.encode("utf-8") if isinstance(data, str) else data


def sign_data(private_key: rsa.RSAPrivateKey, data: str | bytes) -> str:
    """Hash the data with SHA-256 and sign it. Returns the signature as Base64 text."""
    signature = private_key.sign(to_bytes(data), pss_padding(), hashes.SHA256())
    return base64.b64encode(signature).decode("ascii")


def verify_signature(public_key: rsa.RSAPublicKey, data: str | bytes, signature_b64: str) -> tuple[bool, str]:
    """Check a signature. Returns (True, reason) or (False, reason), never crashes."""
    try:
        signature = base64.b64decode(signature_b64, validate=True)
        public_key.verify(signature, to_bytes(data), pss_padding(), hashes.SHA256())
        return True, "Signature VALID: message is authentic and unchanged."
    except InvalidSignature:
        return False, "Signature INVALID: message or signature was changed, or wrong public key."
    except (ValueError, binascii.Error):
        return False, "Signature INVALID: signature is not valid Base64."


if __name__ == "__main__":
    # Quick self-check: python3 -m src.signatures
    from pathlib import Path

    from src.key_manager import create_user_keys, key_paths, load_private_key, load_public_key
    from src.rsa_crypto import tamper_ciphertext  # same one-bit flip works on any Base64 data

    for user in ("dua", "samar", "rabia"):
        if not key_paths(user)[1].exists():
            create_user_keys(user)
    dua_private = load_private_key(key_paths("dua")[0])
    dua_public = load_public_key(key_paths("dua")[1])
    rabia_public = load_public_key(key_paths("rabia")[1])

    message = "Group 03 test: Dua confirms the lab report is final"
    signature = sign_data(dua_private, message)

    print("RSA-PSS (SHA-256) self-check")
    print(f"  Dua signs:  {signature[:48]}...")
    checks = [
        ("Samar verifies with Dua's public key", dua_public, message, signature),
        ("Rabia changes the message", dua_public, message.replace("final", "draft"), signature),
        ("Rabia flips one bit of the signature", dua_public, message, tamper_ciphertext(signature)),
        ("Verify with Rabia's public key (wrong key)", rabia_public, message, signature),
    ]
    for label, key, data, sig in checks:
        ok, reason = verify_signature(key, data, sig)
        print(f"  {label}: {reason}")

    # Save files so OpenSSL can verify the same signature independently
    out = Path("results/demo_output")
    out.mkdir(parents=True, exist_ok=True)
    (out / "signed_message.txt").write_text(message)
    (out / "signed_message.sig").write_bytes(base64.b64decode(signature))
    print(f"  Saved {out}/signed_message.txt and signed_message.sig for the OpenSSL cross-check")
