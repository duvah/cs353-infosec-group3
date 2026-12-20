# Dua Sameen | CMS ID: 547798 | Group 03 | CS 353 Information Security | Fall 2026
# key_directory.py  (Extension B)
# A simple JSON "phone book" of PUBLIC keys: username -> key path, size, SHA-256 fingerprint.
# Private keys are never stored here. Before a key is used, its fingerprint is re-checked,
# so a swapped .pem file (a man-in-the-middle trick) is detected.

import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import rsa

from src.key_manager import load_public_key, public_key_fingerprint

DIRECTORY_PATH = Path("data/key_directory.json")


def load_directory(path: Path = DIRECTORY_PATH) -> dict:
    path = Path(path)
    return json.loads(path.read_text()) if path.exists() else {}


def save_directory(directory: dict, path: Path = DIRECTORY_PATH) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(directory, indent=2, sort_keys=True))


def register_user(username: str, public_key_path: Path, path: Path = DIRECTORY_PATH) -> dict:
    """Add or update a user's PUBLIC key entry. Refuses private key files."""
    public_key_path = Path(public_key_path)
    if "PRIVATE KEY" in public_key_path.read_text():
        raise ValueError("Refused: that is a PRIVATE key. Only public keys go in the directory.")
    public_key = load_public_key(public_key_path)

    entry = {
        "public_key_path": str(public_key_path),
        "key_size": public_key.key_size,
        "fingerprint_sha256": public_key_fingerprint(public_key),
        "registered_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    directory = load_directory(path)
    directory[username.strip().lower()] = entry
    save_directory(directory, path)
    return entry


def verify_user(username: str, path: Path = DIRECTORY_PATH) -> tuple[bool, str]:
    """Check the .pem file on disk still matches the stored fingerprint."""
    entry = load_directory(path).get(username.strip().lower())
    if entry is None:
        return False, f"'{username}' is not registered in the key directory."
    try:
        current = public_key_fingerprint(load_public_key(entry["public_key_path"]))
    except (OSError, ValueError):
        return False, f"Public key file for '{username}' is missing or unreadable."
    if current != entry["fingerprint_sha256"]:
        return False, f"FINGERPRINT MISMATCH for '{username}': key file was replaced. Possible MITM."
    return True, f"Fingerprint OK for '{username}' ({current[:16]}...)."


def lookup_public_key(username: str, path: Path = DIRECTORY_PATH) -> rsa.RSAPublicKey:
    """Return a user's public key only if its fingerprint still matches."""
    ok, reason = verify_user(username, path)
    if not ok:
        raise ValueError(reason)
    return load_public_key(load_directory(path)[username.strip().lower()]["public_key_path"])


if __name__ == "__main__":
    # Quick self-check: python3 -m src.key_directory
    from src.key_manager import create_user_keys, key_paths

    print("Key Directory self-check")
    for user in ("dua", "samar", "rabia"):
        if not key_paths(user)[1].exists():
            create_user_keys(user)
        entry = register_user(user, key_paths(user)[1])
        print(f"  Registered {user:<6} {entry['key_size']}-bit  {entry['fingerprint_sha256'][:16]}...")

    try:
        register_user("dua", key_paths("dua")[0])
    except ValueError as error:
        print(f"  Register Dua's PRIVATE key: {error}")

    for user in ("dua", "samar", "rabia"):
        print(f"  Verify {user}: {verify_user(user)[1]}")

    # Attack: Rabia replaces Samar's public key file with her own, hoping Dua encrypts to Rabia
    samar_pub = key_paths("samar")[1]
    original = samar_pub.read_bytes()
    try:
        samar_pub.write_bytes(key_paths("rabia")[1].read_bytes())
        print(f"  Rabia swaps samar_public.pem -> Verify samar: {verify_user('samar')[1]}")
        try:
            lookup_public_key("samar")
        except ValueError:
            print("  Dua's lookup of Samar's key: REFUSED, nothing gets encrypted to Rabia")
    finally:
        samar_pub.write_bytes(original)  # undo the simulated attack
    print(f"  After restoring the real file -> Verify samar: {verify_user('samar')[1]}")
