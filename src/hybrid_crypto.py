# Dua Sameen | CMS ID: 547798 | Group 03 | CS 353 Information Security | Fall 2026
# hybrid_crypto.py  (Extension A)
# Hybrid encryption for files of any size:
#   AES-256-GCM encrypts the file (fast, detects tampering),
#   RSA-OAEP encrypts only the 32-byte AES key (with the receiver's public key).

import base64
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.rsa_crypto import decrypt_message, encrypt_message

NONCE_BYTES = 12  # 96-bit nonce, the size GCM is designed for


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def encrypt_file(public_key: rsa.RSAPublicKey, input_path: Path, bundle_path: Path) -> dict:
    """Encrypt a file for the receiver and save a JSON bundle."""
    input_path = Path(input_path)
    plaintext = input_path.read_bytes()

    aes_key = AESGCM.generate_key(bit_length=256)  # fresh random key for every file
    nonce = os.urandom(NONCE_BYTES)                 # fresh random nonce: never reuse with the same key
    filename = input_path.name
    # The filename is passed as "associated data": not secret, but any change to it is detected.
    ciphertext_and_tag = AESGCM(aes_key).encrypt(nonce, plaintext, filename.encode("utf-8"))

    bundle = {
        "algorithm": "AES-256-GCM + RSA-OAEP-SHA256",
        "original_filename": filename,
        "encrypted_key": encrypt_message(public_key, aes_key),  # already Base64
        "nonce": b64(nonce),
        "ciphertext_and_tag": b64(ciphertext_and_tag),
    }
    bundle_path = Path(bundle_path)
    bundle_path.parent.mkdir(parents=True, exist_ok=True)
    bundle_path.write_text(json.dumps(bundle, indent=2))
    return bundle


def decrypt_file(private_key: rsa.RSAPrivateKey, bundle_path: Path, output_dir: Path) -> Path:
    """Open a JSON bundle, check integrity, and write the decrypted file. Returns its path."""
    try:
        bundle = json.loads(Path(bundle_path).read_text())
        nonce = base64.b64decode(bundle["nonce"], validate=True)
        ciphertext_and_tag = base64.b64decode(bundle["ciphertext_and_tag"], validate=True)
        filename = bundle["original_filename"]
        encrypted_key = bundle["encrypted_key"]
    except (ValueError, KeyError, TypeError):
        raise ValueError("Bundle is damaged or not a valid hybrid bundle.")

    aes_key = decrypt_message(private_key, encrypted_key)  # raises ValueError on wrong key / tampering
    try:
        plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext_and_tag, filename.encode("utf-8"))
    except (InvalidTag, ValueError):
        raise ValueError("Integrity check FAILED: ciphertext, nonce, tag or filename was tampered.")

    # Keep only the bare file name, so a malicious bundle cannot write to ../../somewhere
    output_path = Path(output_dir) / f"decrypted_{Path(filename).name}"
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(plaintext)
    return output_path


def tamper_bundle(bundle_path: Path, field: str, tampered_path: Path) -> None:
    """Attack simulation: copy the bundle and flip one bit in one field."""
    bundle = json.loads(Path(bundle_path).read_text())
    if field == "original_filename":
        bundle[field] = "renamed_by_rabia.txt"
    else:
        data = bytearray(base64.b64decode(bundle[field]))
        data[len(data) // 2] ^= 0x01
        bundle[field] = b64(bytes(data))
    Path(tampered_path).write_text(json.dumps(bundle, indent=2))


if __name__ == "__main__":
    # Quick self-check: python3 -m src.hybrid_crypto
    from src.key_manager import create_user_keys, key_paths, load_private_key, load_public_key

    for user in ("dua", "samar", "rabia"):
        if not key_paths(user)[1].exists():
            create_user_keys(user)
    samar_public = load_public_key(key_paths("samar")[1])
    samar_private = load_private_key(key_paths("samar")[0])
    rabia_private = load_private_key(key_paths("rabia")[0])

    source = Path("data/sample_large_file.txt")
    out = Path("results/demo_output")
    bundle_path = out / "sample_large_file.bundle.json"

    print("Hybrid AES-256-GCM + RSA-OAEP self-check")
    print(f"  File: {source} ({source.stat().st_size} bytes)")
    try:
        encrypt_message(samar_public, source.read_bytes())
    except ValueError as error:
        print(f"  Direct RSA: REJECTED ({error})")

    encrypt_file(samar_public, source, bundle_path)
    print(f"  Dua encrypts for Samar -> {bundle_path}")
    result = decrypt_file(samar_private, bundle_path, out)
    same = result.read_bytes() == source.read_bytes()
    print(f"  Samar decrypts -> {result}  (identical to original: {same})")

    attacks = [("Rabia opens it with HER key", rabia_private, bundle_path)]
    for field in ("ciphertext_and_tag", "nonce", "encrypted_key", "original_filename"):
        tampered = out / f"tampered_{field}.json"
        tamper_bundle(bundle_path, field, tampered)
        attacks.append((f"Rabia tampers {field}", samar_private, tampered))
    for label, key, path in attacks:
        try:
            decrypt_file(key, path, out)
            print(f"  {label}: UNEXPECTED SUCCESS")
        except ValueError as error:
            print(f"  {label}: REJECTED ({error})")
