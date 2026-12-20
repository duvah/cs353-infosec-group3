# Dua Sameen | CMS ID: 547798 | Group 03 | CS 353 Information Security | Fall 2026
# key_manager.py
# Generates RSA key pairs, saves/loads them as PEM files, and computes
# SHA-256 public-key fingerprints. Uses the vetted `cryptography` library.

import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

KEYS_DIR = Path("keys")
ALLOWED_KEY_SIZES = (2048, 3072, 4096)
PUBLIC_EXPONENT = 65537  # standard e: prime, fast to compute, avoids small-e attacks


def generate_key_pair(key_size: int = 2048) -> rsa.RSAPrivateKey:
    """Create a new RSA private key. The public key lives inside it."""
    if key_size not in ALLOWED_KEY_SIZES:
        raise ValueError(f"Key size must be one of {ALLOWED_KEY_SIZES}, got {key_size}")
    return rsa.generate_private_key(public_exponent=PUBLIC_EXPONENT, key_size=key_size)


def save_private_key(private_key: rsa.RSAPrivateKey, path: Path, passphrase: str | None = None) -> None:
    """Write the private key as PEM, readable only by the owner (chmod 600)."""
    if passphrase:
        encryption = serialization.BestAvailableEncryption(passphrase.encode())
    else:
        encryption = serialization.NoEncryption()

    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )

    path.parent.mkdir(parents=True, exist_ok=True)
    # Create the file as 600 from the start, so it is never readable by others, even briefly.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    os.chmod(path, 0o600)  # also fixes permissions if the file already existed


def save_public_key(public_key: rsa.RSAPublicKey, path: Path) -> None:
    """Write the public key as PEM. Public keys are safe to share."""
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(pem)


def load_private_key(path: Path, passphrase: str | None = None) -> rsa.RSAPrivateKey:
    """Read a private key PEM file. Raises a clear error on a wrong or missing passphrase."""
    data = Path(path).read_bytes()
    password = passphrase.encode() if passphrase else None
    try:
        return serialization.load_pem_private_key(data, password=password)
    except (ValueError, TypeError) as error:
        raise ValueError(f"Could not load private key {path}: wrong or missing passphrase ({error})")


def load_public_key(path: Path) -> rsa.RSAPublicKey:
    """Read a public key PEM file."""
    return serialization.load_pem_public_key(Path(path).read_bytes())


def public_key_fingerprint(public_key: rsa.RSAPublicKey) -> str:
    """SHA-256 of the DER-encoded public key, as hex.
    Same value as: openssl pkey -pubin -in key.pem -outform DER | sha256sum
    """
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def key_paths(username: str, keys_dir: Path = KEYS_DIR) -> tuple[Path, Path]:
    """Standard file names, e.g. keys/dua_private.pem and keys/dua_public.pem."""
    name = username.strip().lower()
    return keys_dir / f"{name}_private.pem", keys_dir / f"{name}_public.pem"


def create_user_keys(username: str, key_size: int = 2048, passphrase: str | None = None,
                     keys_dir: Path = KEYS_DIR) -> tuple[Path, Path]:
    """Generate and save a key pair for one synthetic user. Returns (private_path, public_path)."""
    private_path, public_path = key_paths(username, keys_dir)
    private_key = generate_key_pair(key_size)
    save_private_key(private_key, private_path, passphrase)
    save_public_key(private_key.public_key(), public_path)
    return private_path, public_path


if __name__ == "__main__":
    # Quick self-check: python3 -m src.key_manager
    print("Key Manager self-check")
    for user in ("dua", "samar", "rabia"):
        priv_path, pub_path = create_user_keys(user, 2048)
        public_key = load_public_key(pub_path)
        mode = oct(os.stat(priv_path).st_mode & 0o777)
        print(f"  {user:<6} {public_key.key_size}-bit  private={priv_path} ({mode})  public={pub_path}")
        print(f"         fingerprint SHA-256: {public_key_fingerprint(public_key)}")

    # Passphrase-protected key: right passphrase loads, wrong one is refused
    priv_path, _ = create_user_keys("dua_protected", 2048, passphrase="test-pass-123")
    load_private_key(priv_path, "test-pass-123")
    print("  Passphrase key: correct passphrase loads OK")
    try:
        load_private_key(priv_path, "wrong-pass")
    except ValueError:
        print("  Passphrase key: wrong passphrase rejected OK")
