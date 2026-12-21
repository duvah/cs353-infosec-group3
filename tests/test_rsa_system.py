# Dua Sameen | CMS ID: 547798 | Group 03 | CS 353 Information Security | Fall 2026
# test_rsa_system.py
# Automated tests: every positive flow and every negative / tampering case.
# Run:  pytest -v
# All files are written to pytest's temporary folder, so real keys in keys/ are never touched.

import hashlib
import json
import os
import shutil
import subprocess

import pytest

from src import cert_utils, hybrid_crypto, key_directory, key_manager, rsa_crypto, signatures

MESSAGE = "Group 03 test: Dua confirms the lab report is final"


# ---------- shared test keys (made once, in memory) ----------

@pytest.fixture(scope="session")
def dua():
    return key_manager.generate_key_pair(2048)


@pytest.fixture(scope="session")
def samar():
    return key_manager.generate_key_pair(2048)


@pytest.fixture(scope="session")
def rabia():
    return key_manager.generate_key_pair(2048)


# ---------- key_manager ----------

@pytest.mark.parametrize("size", [2048, 3072, 4096])
def test_keygen_supported_sizes(size):
    assert key_manager.generate_key_pair(size).key_size == size


def test_keygen_rejects_weak_size():
    with pytest.raises(ValueError):
        key_manager.generate_key_pair(1024)


def test_private_key_file_is_chmod_600(tmp_path):
    private_path, public_path = key_manager.create_user_keys("dua", keys_dir=tmp_path)
    assert os.stat(private_path).st_mode & 0o777 == 0o600
    assert "PRIVATE KEY" in private_path.read_text()
    assert "PUBLIC KEY" in public_path.read_text()


def test_passphrase_right_loads_wrong_refused(tmp_path):
    private_path, _ = key_manager.create_user_keys("dua", passphrase="test-pass-123", keys_dir=tmp_path)
    assert "ENCRYPTED PRIVATE KEY" in private_path.read_text()
    key_manager.load_private_key(private_path, "test-pass-123")
    with pytest.raises(ValueError):
        key_manager.load_private_key(private_path, "wrong-pass")
    with pytest.raises(ValueError):
        key_manager.load_private_key(private_path)  # no passphrase given


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl not installed")
def test_fingerprint_matches_openssl(tmp_path):
    _, public_path = key_manager.create_user_keys("dua", keys_dir=tmp_path)
    der = subprocess.run(["openssl", "pkey", "-pubin", "-in", str(public_path), "-outform", "DER"],
                         capture_output=True, check=True).stdout
    expected = hashlib.sha256(der).hexdigest()
    assert key_manager.public_key_fingerprint(key_manager.load_public_key(public_path)) == expected


# ---------- rsa_crypto (RSA-OAEP) ----------

def test_oaep_encrypt_decrypt_roundtrip(samar):
    ciphertext = rsa_crypto.encrypt_message(samar.public_key(), MESSAGE)
    assert rsa_crypto.decrypt_message(samar, ciphertext).decode() == MESSAGE


def test_oaep_is_randomized(samar):
    first = rsa_crypto.encrypt_message(samar.public_key(), MESSAGE)
    second = rsa_crypto.encrypt_message(samar.public_key(), MESSAGE)
    assert first != second


@pytest.mark.parametrize("size, limit", [(2048, 190), (3072, 318), (4096, 446)])
def test_max_plaintext_formula(size, limit):
    assert rsa_crypto.max_plaintext_bytes(size) == limit


def test_exactly_190_bytes_allowed_191_rejected(samar):
    rsa_crypto.encrypt_message(samar.public_key(), "A" * 190)
    with pytest.raises(ValueError, match="Hybrid"):
        rsa_crypto.encrypt_message(samar.public_key(), "A" * 191)


def test_tampered_ciphertext_fails(samar):
    ciphertext = rsa_crypto.encrypt_message(samar.public_key(), MESSAGE)
    with pytest.raises(ValueError, match="Decryption failed"):
        rsa_crypto.decrypt_message(samar, rsa_crypto.tamper_ciphertext(ciphertext))


def test_wrong_private_key_fails(samar, rabia):
    ciphertext = rsa_crypto.encrypt_message(samar.public_key(), MESSAGE)
    with pytest.raises(ValueError, match="Decryption failed"):
        rsa_crypto.decrypt_message(rabia, ciphertext)


def test_garbage_ciphertext_fails(samar):
    with pytest.raises(ValueError):
        rsa_crypto.decrypt_message(samar, "this is not base64 !!!")


# ---------- signatures (RSA-PSS) ----------

def test_valid_signature_verifies(dua):
    signature = signatures.sign_data(dua, MESSAGE)
    ok, _ = signatures.verify_signature(dua.public_key(), MESSAGE, signature)
    assert ok


def test_tampered_message_after_signing_fails(dua):
    signature = signatures.sign_data(dua, MESSAGE)
    ok, reason = signatures.verify_signature(dua.public_key(), MESSAGE.replace("final", "draft"), signature)
    assert not ok and "INVALID" in reason


def test_tampered_signature_fails(dua):
    signature = rsa_crypto.tamper_ciphertext(signatures.sign_data(dua, MESSAGE))
    ok, _ = signatures.verify_signature(dua.public_key(), MESSAGE, signature)
    assert not ok


def test_wrong_public_key_fails(dua, rabia):
    signature = signatures.sign_data(dua, MESSAGE)
    ok, _ = signatures.verify_signature(rabia.public_key(), MESSAGE, signature)
    assert not ok


def test_garbage_signature_fails_without_crash(dua):
    ok, reason = signatures.verify_signature(dua.public_key(), MESSAGE, "not-base64!!")
    assert not ok and "Base64" in reason


# ---------- hybrid_crypto (AES-256-GCM + RSA-OAEP) ----------

@pytest.fixture
def large_file(tmp_path):
    path = tmp_path / "large.txt"
    path.write_text("Synthetic Group 03 test line.\n" * 500)  # about 15 KB, far above 190 bytes
    return path


def test_hybrid_roundtrip_large_file(samar, large_file, tmp_path):
    bundle = tmp_path / "bundle.json"
    hybrid_crypto.encrypt_file(samar.public_key(), large_file, bundle)
    output = hybrid_crypto.decrypt_file(samar, bundle, tmp_path / "out")
    assert output.read_bytes() == large_file.read_bytes()


def test_bundle_contains_no_plaintext_or_aes_key(samar, large_file, tmp_path):
    bundle = tmp_path / "bundle.json"
    hybrid_crypto.encrypt_file(samar.public_key(), large_file, bundle)
    text = bundle.read_text()
    assert "Synthetic Group 03" not in text
    assert set(json.loads(text)) == {"algorithm", "original_filename", "encrypted_key", "nonce", "ciphertext_and_tag"}


@pytest.mark.parametrize("field", ["ciphertext_and_tag", "nonce", "encrypted_key", "original_filename"])
def test_hybrid_tampered_field_fails(samar, large_file, tmp_path, field):
    bundle = tmp_path / "bundle.json"
    tampered = tmp_path / "tampered.json"
    hybrid_crypto.encrypt_file(samar.public_key(), large_file, bundle)
    hybrid_crypto.tamper_bundle(bundle, field, tampered)
    with pytest.raises(ValueError):
        hybrid_crypto.decrypt_file(samar, tampered, tmp_path / "out")


def test_hybrid_wrong_private_key_fails(samar, rabia, large_file, tmp_path):
    bundle = tmp_path / "bundle.json"
    hybrid_crypto.encrypt_file(samar.public_key(), large_file, bundle)
    with pytest.raises(ValueError):
        hybrid_crypto.decrypt_file(rabia, bundle, tmp_path / "out")


def test_hybrid_damaged_bundle_fails(samar, tmp_path):
    bundle = tmp_path / "broken.json"
    bundle.write_text("{ not json")
    with pytest.raises(ValueError, match="damaged"):
        hybrid_crypto.decrypt_file(samar, bundle, tmp_path / "out")


# ---------- key_directory ----------

@pytest.fixture
def directory(tmp_path):
    for user in ("dua", "samar", "rabia"):
        key_manager.create_user_keys(user, keys_dir=tmp_path)
    return tmp_path


def test_register_and_verify(directory):
    db = directory / "key_directory.json"
    entry = key_directory.register_user("samar", directory / "samar_public.pem", db)
    assert entry["key_size"] == 2048 and len(entry["fingerprint_sha256"]) == 64
    assert key_directory.verify_user("samar", db)[0]
    assert "PRIVATE" not in db.read_text()


def test_directory_refuses_private_key(directory):
    with pytest.raises(ValueError, match="PRIVATE"):
        key_directory.register_user("dua", directory / "dua_private.pem", directory / "key_directory.json")


def test_swapped_key_file_detected(directory):
    db = directory / "key_directory.json"
    key_directory.register_user("samar", directory / "samar_public.pem", db)
    shutil.copy(directory / "rabia_public.pem", directory / "samar_public.pem")  # Rabia's MITM swap
    ok, reason = key_directory.verify_user("samar", db)
    assert not ok and "MISMATCH" in reason
    with pytest.raises(ValueError):
        key_directory.lookup_public_key("samar", db)


def test_unknown_user_not_found(directory):
    ok, _ = key_directory.verify_user("nobody", directory / "key_directory.json")
    assert not ok


# ---------- cert_utils (self-signed X.509) ----------

def test_certificate_fields(dua, tmp_path):
    cert = cert_utils.create_self_signed_cert(dua, "Dua", tmp_path / "dua_cert.pem")
    info = cert_utils.describe_cert(cert)
    assert "CN=Dua" in info["subject"]
    assert info["subject"] == info["issuer"]  # self-signed
    assert "NOT CA-TRUSTED" in info["subject"]
    assert info["key_size"] == 2048 and info["signature_hash"] == "sha256"
    assert cert.public_key().public_numbers() == dua.public_key().public_numbers()
    assert (cert.not_valid_after_utc - cert.not_valid_before_utc).days == 365
    assert cert_utils.load_cert(tmp_path / "dua_cert.pem") == cert


def test_certificate_self_signature_valid(dua, tmp_path):
    cert = cert_utils.create_self_signed_cert(dua, "Dua", tmp_path / "dua_cert.pem")
    assert cert_utils.verify_self_signed(cert)[0]


def test_fake_self_signed_cert_shows_trust_gap(dua, rabia, tmp_path):
    real = cert_utils.create_self_signed_cert(dua, "Dua", tmp_path / "real.pem")
    fake = cert_utils.create_self_signed_cert(rabia, "Dua", tmp_path / "fake.pem")
    assert cert_utils.verify_self_signed(fake)[0]  # the fake ALSO verifies: self-signing proves nothing
    assert real.fingerprint(cert_utils.hashes.SHA256()) != fake.fingerprint(cert_utils.hashes.SHA256())
