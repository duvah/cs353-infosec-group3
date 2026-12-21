# Dua Sameen | CMS ID: 547798 | Group 03 | CS 353 Information Security | Fall 2026
# main.py
# Menu-driven command-line interface that ties all modules together.
# Run:  python3 -m src.main          (interactive menu)
#       python3 -m src.main --demo   (runs the full story automatically, no typing)

import os
import sys
import time
from getpass import getpass
from pathlib import Path

from src import cert_utils, hybrid_crypto, key_directory, key_manager, rsa_crypto, signatures

USERS = ("dua", "samar", "rabia")
OUT = Path("results/demo_output")
DEMO = "--demo" in sys.argv  # demo mode: every question takes its default answer
last = {}  # remembers the last ciphertext, signature and bundle between menu choices


# ---------- small helpers ----------

def ask(prompt: str, default: str = "") -> str:
    if DEMO:
        print(f"{prompt}: {default}")
        return default
    answer = input(f"{prompt} [{default}]: ").strip() if default else input(f"{prompt}: ").strip()
    return answer or default


def ask_user(prompt: str, default: str) -> str:
    user = ask(f"{prompt} (dua/samar/rabia)", default).lower()
    if user not in USERS:
        raise ValueError(f"Unknown user '{user}'. Use dua, samar or rabia.")
    return user


def private_key_of(user: str):
    """Load a private key, asking for the passphrase only if the file is protected."""
    path = key_manager.key_paths(user)[0]
    try:
        return key_manager.load_private_key(path)
    except ValueError:
        return key_manager.load_private_key(path, getpass(f"Passphrase for {user}: "))


def public_key_of(user: str):
    """Use the key directory (fingerprint-checked) when the user is registered."""
    if user in key_directory.load_directory():
        return key_directory.lookup_public_key(user)  # raises ValueError on fingerprint mismatch
    print(f"  Note: {user} is not in the key directory, so the fingerprint was not checked.")
    return key_manager.load_public_key(key_manager.key_paths(user)[1])


def ensure_keys() -> None:
    for user in USERS:
        if not key_manager.key_paths(user)[1].exists():
            key_manager.create_user_keys(user)
            print(f"  Created 2048-bit keys for {user}")


def result(ok: bool, text: str) -> None:
    print(f"  [{'PASS' if ok else 'FAIL'}] {text}")


# ---------- menu actions ----------

def generate_keys() -> None:
    user = ask_user("Generate keys for", "dua")
    size = int(ask("Key size 2048 / 3072 / 4096", "2048"))
    passphrase = getpass("Optional passphrase (Enter for none): ") or None
    private_path, public_path = key_manager.create_user_keys(user, size, passphrase)
    key_directory.register_user(user, public_path)
    print(f"  Saved {private_path} (chmod 600) and {public_path}, registered in key directory")


def show_keys() -> None:
    for user in USERS:
        private_path, public_path = key_manager.key_paths(user)
        if not public_path.exists():
            print(f"  {user:<6} no keys yet")
            continue
        public_key = key_manager.load_public_key(public_path)
        mode = oct(os.stat(private_path).st_mode & 0o777)
        print(f"  {user:<6} {public_key.key_size}-bit  private {mode}  "
              f"fingerprint {key_manager.public_key_fingerprint(public_key)[:24]}...")


def encrypt_menu() -> None:
    sender = ask_user("Sender", "dua")
    recipient = ask_user("Recipient", "samar")
    message = ask("Message", f"Group 03 test: {sender.title()} to {recipient.title()}, meet at the lab at 5")
    last["ciphertext"] = rsa_crypto.encrypt_message(public_key_of(recipient), message)
    last["recipient"] = recipient
    print(f"  Encrypted with {recipient}'s PUBLIC key: {last['ciphertext'][:60]}...")


def decrypt_menu() -> None:
    if "ciphertext" not in last:
        raise ValueError("Encrypt a message first (option 3).")
    user = ask_user("Who is decrypting", last["recipient"])
    print(f"  Decrypted: {rsa_crypto.decrypt_message(private_key_of(user), last['ciphertext']).decode()}")


def sign_menu() -> None:
    signer = ask_user("Signer", "dua")
    message = ask("Message to sign", "Group 03 test: Dua confirms the lab report is final")
    last.update(signed_message=message, signature=signatures.sign_data(private_key_of(signer), message), signer=signer)
    print(f"  Signed with {signer}'s PRIVATE key: {last['signature'][:60]}...")


def verify_menu() -> None:
    if "signature" not in last:
        raise ValueError("Sign a message first (option 5).")
    claimed = ask_user("Verify as signed by", last["signer"])
    ok, reason = signatures.verify_signature(public_key_of(claimed), last["signed_message"], last["signature"])
    result(ok, reason)


def hybrid_encrypt_menu() -> None:
    recipient = ask_user("Recipient", "samar")
    source = Path(ask("File to encrypt", "data/sample_large_file.txt"))
    bundle_path = OUT / f"{source.name}.bundle.json"
    hybrid_crypto.encrypt_file(public_key_of(recipient), source, bundle_path)
    last.update(bundle=bundle_path, bundle_recipient=recipient, bundle_source=source)
    print(f"  {source} ({source.stat().st_size} bytes) -> {bundle_path}")


def hybrid_decrypt_menu() -> None:
    if "bundle" not in last:
        raise ValueError("Hybrid-encrypt a file first (option 7).")
    user = ask_user("Who is decrypting", last["bundle_recipient"])
    output = hybrid_crypto.decrypt_file(private_key_of(user), last["bundle"], OUT)
    same = output.read_bytes() == Path(last["bundle_source"]).read_bytes()
    print(f"  Decrypted to {output}  (identical to original: {same})")


def directory_menu() -> None:
    ensure_keys()
    for user in USERS:
        key_directory.register_user(user, key_manager.key_paths(user)[1])
    for user in USERS:
        result(*key_directory.verify_user(user))
    print(f"  Directory saved in {key_directory.DIRECTORY_PATH} (public keys only)")


def certificate_menu() -> None:
    user = ask_user("Certificate for", "dua")
    cert_path = Path(f"keys/{user}_cert.pem")
    cert = cert_utils.create_self_signed_cert(private_key_of(user), user.title(), cert_path)
    for field, value in cert_utils.describe_cert(cert).items():
        print(f"  {field:<24} {value}")
    result(*cert_utils.verify_self_signed(cert))
    print(f"  Inspect with OpenSSL: openssl x509 -in {cert_path} -text -noout")


def attack_menu() -> None:
    """Rabia tries every attack. Each line must say PASS (= the attack was blocked)."""
    ensure_keys()
    dua_priv, samar_priv, rabia_priv = (private_key_of(u) for u in USERS)
    dua_pub, samar_pub = dua_priv.public_key(), samar_priv.public_key()
    message = "Group 03 test: Dua confirms the lab report is final"
    signature = signatures.sign_data(dua_priv, message)
    ciphertext = rsa_crypto.encrypt_message(samar_pub, "Group 03 test: meet at the lab at 5")

    print("  Simulated attacks by Rabia (PASS = attack blocked):")
    ok, _ = signatures.verify_signature(dua_pub, message.replace("final", "draft"), signature)
    result(not ok, "Tampered message after signing -> signature rejected")
    ok, _ = signatures.verify_signature(dua_pub, message, rsa_crypto.tamper_ciphertext(signature))
    result(not ok, "Tampered signature bytes -> signature rejected")
    ok, _ = signatures.verify_signature(rabia_priv.public_key(), message, signature)
    result(not ok, "Wrong public key used to verify -> signature rejected")

    for label, key, data in [("Tampered ciphertext", samar_priv, rsa_crypto.tamper_ciphertext(ciphertext)),
                             ("Wrong private key (Rabia's) used to decrypt", rabia_priv, ciphertext)]:
        try:
            rsa_crypto.decrypt_message(key, data)
            result(False, f"{label} -> decrypted (SHOULD NOT HAPPEN)")
        except ValueError:
            result(True, f"{label} -> decryption refused")

    try:
        rsa_crypto.encrypt_message(samar_pub, "A" * 191)
        result(False, "191-byte message -> encrypted (SHOULD NOT HAPPEN)")
    except ValueError:
        result(True, f"191-byte message -> refused (limit {rsa_crypto.max_plaintext_bytes(samar_pub.key_size)} bytes), use Hybrid")

    bundle = OUT / "attack_bundle.json"
    hybrid_crypto.encrypt_file(samar_pub, Path("data/sample_large_file.txt"), bundle)
    hybrid_crypto.tamper_bundle(bundle, "ciphertext_and_tag", OUT / "attack_bundle_tampered.json")
    try:
        hybrid_crypto.decrypt_file(samar_priv, OUT / "attack_bundle_tampered.json", OUT)
        result(False, "Tampered hybrid bundle -> decrypted (SHOULD NOT HAPPEN)")
    except ValueError:
        result(True, "Tampered hybrid bundle (one bit) -> AES-GCM tag check failed")


def key_size_menu() -> None:
    print(f"  {'Key size':<10}{'Keygen (s)':>12}{'Max OAEP msg':>14}{'Encrypt (ms)':>14}{'Decrypt (ms)':>14}")
    for size in key_manager.ALLOWED_KEY_SIZES:
        start = time.perf_counter()
        private_key = key_manager.generate_key_pair(size)
        keygen = time.perf_counter() - start
        start = time.perf_counter()
        ciphertext = rsa_crypto.encrypt_message(private_key.public_key(), "Group 03 timing test")
        encrypt_ms = (time.perf_counter() - start) * 1000
        start = time.perf_counter()
        rsa_crypto.decrypt_message(private_key, ciphertext)
        decrypt_ms = (time.perf_counter() - start) * 1000
        print(f"  {size:<10}{keygen:>12.3f}{rsa_crypto.max_plaintext_bytes(size):>11} B{encrypt_ms:>14.3f}{decrypt_ms:>14.3f}")
    print("  Single run, numbers vary. See scripts/benchmark.py for averaged results.")


MENU = [
    ("Generate key pair for a user", generate_keys),
    ("Show keys, permissions and fingerprints", show_keys),
    ("Encrypt a message (RSA-OAEP)", encrypt_menu),
    ("Decrypt the last message", decrypt_menu),
    ("Sign a message (RSA-PSS)", sign_menu),
    ("Verify the last signature", verify_menu),
    ("Hybrid encrypt a file (AES-256-GCM + RSA)", hybrid_encrypt_menu),
    ("Hybrid decrypt the last bundle", hybrid_decrypt_menu),
    ("Key directory: register and verify all users", directory_menu),
    ("Create and inspect a self-signed X.509 certificate", certificate_menu),
    ("Simulate tampering attacks (Rabia)", attack_menu),
    ("Compare key sizes (2048 / 3072 / 4096)", key_size_menu),
]


def run_demo() -> None:
    """Non-interactive run of the whole story, used by scripts/run_demo.sh and the video."""
    ensure_keys()
    for number in (2, 9, 3, 4, 5, 6, 7, 8, 11):
        label, action = MENU[number - 1]
        print(f"\n== {number}. {label} ==")
        action()


def main() -> None:
    print("RSA-Based Secure Communication and Digital Signature System")
    print("CS 353 Group 03 | Synthetic users: Dua (sender), Samar (receiver), Rabia (attacker)")
    if DEMO:
        run_demo()
        return
    while True:
        print()
        for number, (label, _) in enumerate(MENU, start=1):
            print(f"  {number:>2}. {label}")
        print("   0. Exit")
        choice = input("Choose: ").strip()
        if choice == "0":
            break
        if not choice.isdigit() or not 1 <= int(choice) <= len(MENU):
            print("  Please type a number from the menu.")
            continue
        try:
            MENU[int(choice) - 1][1]()
        except (ValueError, OSError) as error:  # friendly message instead of a crash
            print(f"  Error: {error}")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nBye.")
