# RSA-Based Secure Communication and Digital Signature System

**CS 353 Information Security, Fall 2026, Group 03**<br>
Department of Computer Science, NUST Balochistan Campus (NBC), Quetta<br>
Course Instructor: Mr. Ubaid Ullah · Lab Engineer: Engr. Muhammad Abid Hussain

| Member | CMS ID | Role |
|---|---|---|
| Samar Raza | 569171 | Group Leader |
| Dua Sameen | 547798 | Member |
| Rabia Haroon | 559729 | Member |

> Individual contributions are listed in the technical report.

A menu-driven Python command-line system that demonstrates **confidentiality, integrity, authenticity and non-repudiation** with RSA, using the vetted [`cryptography`](https://cryptography.io) library and cross-checked with the **OpenSSL** command line. All users and messages are **synthetic**: Dua (sender), Samar (receiver) and Rabia (attacker) are demo roles only.

---

## Features

| Feature | Module | Algorithm |
|---|---|---|
| RSA key pairs (2048 default, 3072, 4096), PEM export/import, `chmod 600`, optional passphrase | `src/key_manager.py` | RSA, e = 65537, PKCS#8, SHA-256 fingerprint |
| Encrypt / decrypt short messages | `src/rsa_crypto.py` | RSA-OAEP with SHA-256 (max 190 bytes on RSA-2048) |
| Digital signatures | `src/signatures.py` | RSA-PSS with SHA-256, maximum salt |
| **Extension A:** hybrid file encryption | `src/hybrid_crypto.py` | AES-256-GCM + RSA-OAEP key wrapping |
| **Extension B:** public-key directory | `src/key_directory.py` | SHA-256 fingerprints, key-swap (MITM) detection |
| **Extension C:** self-signed X.509 certificates | `src/cert_utils.py` | X.509 v3, SHA-256 (EDUCATIONAL, NOT CA-TRUSTED) |
| Menu CLI + tampering simulation | `src/main.py` | Ties every module together |
| Automated tests | `tests/test_rsa_system.py` | 36 pytest tests, positive and negative |
| Performance benchmark | `scripts/benchmark.py` | Key sizes, direct RSA vs hybrid |
| OpenSSL cross-verification | `scripts/openssl_check.sh` | Independent check of keys, signatures, certificates |

## Architecture

```
                         +-----------------------+
                         |  src/main.py (menu)   |
                         +-----------+-----------+
     +-------------+-------------+---+---------+--------------+-------------+
     v             v             v             v              v             v
 key_manager   rsa_crypto    signatures   hybrid_crypto  key_directory   cert_utils
 keygen, PEM   OAEP enc/dec  PSS sign/    AES-GCM +      user -> pubkey  self-signed
 chmod 600     190-B limit   verify       RSA-OAEP       + fingerprint   X.509
     |                                                                      |
     +---- keys/ (private, git-ignored)      data/ (synthetic, public) ----+

 tests/ (pytest)   scripts/ (benchmark, OpenSSL check, one-command demo)   docs/
```

Details: [`docs/architecture.md`](docs/architecture.md) · Threats: [`docs/threat_model.md`](docs/threat_model.md) · Setup: [`docs/deployment_and_usage.md`](docs/deployment_and_usage.md)

## Prerequisites

- Ubuntu Linux (tested on Ubuntu 25.10 in VMware Workstation)
- Python 3.10 or newer (tested on 3.13.7), `python3-venv`, `git`, `openssl`
- Python packages: `cryptography` 51.0.1, `pytest` 9.2.0 (pinned in `requirements.txt`)

## Installation

```bash
git clone [https://github.com/duvah/cs353-infosec-group3.git](https://github.com/duvah/cs353-infosec-group3.git)
cd cs353-infosec-group3
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python3 -m src.main            # interactive numbered menu
python3 -m src.main --demo     # full story with default answers, no typing
./scripts/run_demo.sh          # demo + certificate + OpenSSL check + pytest
```

Menu options: 1 generate keys · 2 show keys and fingerprints · 3/4 RSA-OAEP encrypt/decrypt · 5/6 RSA-PSS sign/verify · 7/8 hybrid file encrypt/decrypt · 9 key directory · 10 X.509 certificate · 11 **simulate tampering attacks** · 12 key-size comparison.

Each module also has a short self-check, for example `python3 -m src.rsa_crypto`.

## Testing

```bash
pytest -v
```

36 tests cover every positive flow and every required negative case:

| Attack / error | Expected result |
|---|---|
| Message changed after signing | Signature rejected |
| Signature bytes changed | Signature rejected |
| Wrong public key used to verify | Signature rejected |
| Ciphertext changed | Decryption refused |
| Wrong private key used to decrypt | Decryption refused |
| Message larger than 190 bytes (RSA-2048) | Refused, user pointed to hybrid encryption |
| Any field of a hybrid bundle changed | AES-GCM tag check fails |
| Public key file swapped (MITM) | Fingerprint mismatch, key refused |
| Private key given to key directory | Refused |

## Benchmark

```bash
python3 scripts/benchmark.py      # writes results/benchmark_results.csv
```

Measured on the project VM (Ubuntu 25.10, Python 3.13.7, cryptography 51.0.1):

| Operation | RSA-2048 | RSA-3072 | RSA-4096 |
|---|---|---|---|
| Key generation (avg of 3) | 45.4 ms | 336.2 ms | 716.5 ms |
| OAEP decrypt (avg of 50) | 0.391 ms | 1.068 ms | 2.035 ms |
| PSS sign (avg of 50) | 0.344 ms | 1.141 ms | 1.995 ms |
| Max OAEP plaintext | 190 B | 318 B | 446 B |

A 1 MB file is refused by direct RSA but encrypted by the hybrid scheme in about 9.6 ms.

## OpenSSL cross-verification

```bash
bash scripts/openssl_check.sh
```

Shows the key's bit length, compares the Python and OpenSSL SHA-256 fingerprints (MATCH), verifies a Python-made RSA-PSS signature with `openssl dgst` (and rejects tampered and wrong-key cases), and inspects the X.509 certificate with `openssl x509 -text -noout`.

## Repository layout

```
src/            application modules
tests/          pytest suite
scripts/        benchmark.py, openssl_check.sh, run_demo.sh
data/           synthetic sample files, public-only key_directory.json
config/         settings.example.json (safe template)
docs/           architecture, threat model, deployment guide
results/        benchmark CSV, pytest output, screenshots/
presentation/   report and slide material
keys/           generated keys (git-ignored, never committed)
```

## Security notes and safe-use boundaries

- **Educational project.** Synthetic data only. No real passwords, personal data or external systems.
- **Private keys are never committed.** `.gitignore` blocks `keys/`, `*.pem`, `*.key`, `*.pfx`, `*.p12`, `*.crt` and `.env`, and this was tested with fake key files.
- No custom cryptography: all RSA, AES and hashing comes from the `cryptography` library (OpenSSL backend).
- Self-signed certificates are labelled **NOT CA-TRUSTED** and do not stop man-in-the-middle attacks on their own.
- Known limitations (no replay protection, no forward secrecy, no revocation, not post-quantum) are discussed in [`docs/threat_model.md`](docs/threat_model.md).

## References

1. K. Moriarty et al., *PKCS #1: RSA Cryptography Specifications Version 2.2*, RFC 8017, IETF, 2016.
2. D. Cooper et al., *Internet X.509 Public Key Infrastructure Certificate and CRL Profile*, RFC 5280, IETF, 2008.
3. M. Dworkin, *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*, NIST SP 800-38D, 2007.
4. E. Barker, *Recommendation for Key Management: Part 1 - General*, NIST SP 800-57 Part 1 Rev. 5, 2020.
5. Python Cryptographic Authority, *cryptography* documentation, https://cryptography.io
6. OpenSSL Project, *OpenSSL 3 manual pages* (`rsa`, `pkey`, `dgst`, `x509`, `verify`), https://docs.openssl.org
7. pytest documentation, https://docs.pytest.org

## License

MIT License. See [`LICENSE`](LICENSE).
