# Dua Sameen | CMS ID: 547798 | Group 03 | CS 353 Information Security | Fall 2026
# cert_utils.py  (Extension C)
# Creates and inspects a SELF-SIGNED X.509 certificate that ties a name to a public key.
# EDUCATIONAL ONLY - NOT CA-TRUSTED: anyone can self-sign any name, so this alone does not stop MITM.

import datetime
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ORGANIZATION = "CS 353 Group 03 (EDUCATIONAL - NOT CA-TRUSTED)"


def create_self_signed_cert(private_key: rsa.RSAPrivateKey, common_name: str,
                            cert_path: Path, days: int = 365) -> x509.Certificate:
    """Build a certificate where subject == issuer and sign it with the owner's own private key."""
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORGANIZATION),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "NUST Balochistan Campus"),
        x509.NameAttribute(NameOID.COUNTRY_NAME, "PK"),
    ])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)  # same as subject: that is what "self-signed" means
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, key_encipherment=True, content_commitment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=False,
            crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .sign(private_key, hashes.SHA256())
    )
    Path(cert_path).parent.mkdir(parents=True, exist_ok=True)
    Path(cert_path).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert


def load_cert(cert_path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(Path(cert_path).read_bytes())


def describe_cert(cert: x509.Certificate) -> dict:
    """The main fields, in plain text."""
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": hex(cert.serial_number),
        "valid_from": cert.not_valid_before_utc.isoformat(),
        "valid_to": cert.not_valid_after_utc.isoformat(),
        "key_size": cert.public_key().key_size,
        "signature_hash": cert.signature_hash_algorithm.name,
        "cert_fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
    }


def verify_self_signed(cert: x509.Certificate) -> tuple[bool, str]:
    """Check the certificate's signature with its own public key."""
    try:
        cert.verify_directly_issued_by(cert)
        return True, "Self-signature VALID (proves only that the key holder made it, NOT who they are)."
    except (InvalidSignature, ValueError, TypeError):
        return False, "Self-signature INVALID: certificate was altered."


if __name__ == "__main__":
    # Quick self-check: python3 -m src.cert_utils
    from src.key_manager import create_user_keys, key_paths, load_private_key

    for user in ("dua", "rabia"):
        if not key_paths(user)[1].exists():
            create_user_keys(user)

    print("Self-signed X.509 certificate self-check (EDUCATIONAL - NOT CA-TRUSTED)")
    dua_cert = create_self_signed_cert(load_private_key(key_paths("dua")[0]), "Dua", Path("keys/dua_cert.pem"))
    for field, value in describe_cert(dua_cert).items():
        print(f"  {field:<24} {value}")
    print(f"  Verify Dua's cert:       {verify_self_signed(dua_cert)[1]}")

    # Trust gap demo: Rabia self-signs a certificate that also says "Dua"
    fake = create_self_signed_cert(load_private_key(key_paths("rabia")[0]), "Dua", Path("keys/fake_dua_cert.pem"))
    print(f"  Rabia's FAKE 'Dua' cert: {verify_self_signed(fake)[1]}")
    real_fp = describe_cert(dua_cert)["cert_fingerprint_sha256"]
    fake_fp = describe_cert(fake)["cert_fingerprint_sha256"]
    print(f"  Both say CN=Dua and both verify. Only the fingerprints differ:")
    print(f"    real {real_fp[:32]}...")
    print(f"    fake {fake_fp[:32]}...")
    print("  Lesson: without a trusted CA or an out-of-band fingerprint check, a self-signed cert cannot stop MITM.")
