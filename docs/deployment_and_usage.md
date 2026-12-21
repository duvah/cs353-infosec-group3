# Deployment and Usage Guide

CS 353 Information Security, Fall 2026, Group 03

## 1. Requirements

| Item | Version tested | Check with |
|---|---|---|
| Ubuntu (VMware Workstation VM) | 25.10 | `lsb_release -a` |
| Python | 3.13.7 | `python3 --version` |
| OpenSSL (system, for cross-checks) | 3.5.3 | `openssl version` |
| `cryptography` library | 51.0.1 | `pip show cryptography` |
| pytest | 9.2.0 | `pytest --version` |
| Git | 2.51.0 | `git --version` |

No internet access is needed after installation. No web server, Docker or database is used.

## 2. Installation (fresh Ubuntu machine)

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip openssl git
git clone https://github.com/duvah/cs353-infosec-group3.git
cd cs353-infosec-group3
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Run `source .venv/bin/activate` again in every new terminal. The prompt then starts with `(.venv)`.

## 3. Quick start: one command

```bash
bash scripts/run_demo.sh
```

This runs four parts in order and stops on the first unexpected error:

1. `python3 -m src.main --demo`: keys, RSA-OAEP, RSA-PSS, hybrid file encryption, key directory, attacks
2. `python3 -m src.cert_utils`: self-signed certificate and Rabia's fake certificate
3. `scripts/openssl_check.sh`: independent OpenSSL verification
4. `python3 -m pytest -q`: 36 automated tests

Expected ending: `36 passed` followed by `DEMO COMPLETE`.

## 4. Interactive menu

```bash
python3 -m src.main
```

Users are Dua (sender), Samar (receiver) and Rabia (attacker). Keys are created on first use.

| Option | What it does | What to look for |
|---|---|---|
| 1 | Generate a key pair (2048/3072/4096, optional passphrase) | Paths of the two PEM files |
| 2 | Show keys, permissions and fingerprints | Private key `-rw-------`, SHA-256 fingerprint |
| 3 | Encrypt a message with RSA-OAEP | Base64 ciphertext; more than 190 bytes is refused (2048-bit) |
| 4 | Decrypt the last message | Original text returned |
| 5 | Sign a message with RSA-PSS | Base64 signature |
| 6 | Verify the last signature | `VALID`, or `INVALID` with a reason |
| 7 | Hybrid encrypt a file (AES-256-GCM + RSA-OAEP) | JSON bundle in `results/demo_output/` |
| 8 | Hybrid decrypt the last bundle | `decrypted_<name>` file, identical to the original |
| 9 | Key directory: register and verify users | Fingerprints match; a swapped key shows `MISMATCH` |
| 10 | Create and inspect a self-signed X.509 certificate | Subject = issuer, validity dates, fingerprint |
| 11 | Simulate tampering attacks by Rabia | Every line `[PASS]` (attack blocked) |
| 12 | Compare key sizes | Timing and maximum message size per key size |
| 0 | Exit | |

`python3 -m src.main --demo` runs options 2, 9, 3, 4, 5, 6, 7, 8 and 11 with default answers.

## 5. Running parts on their own

```bash
python3 -m src.key_manager       # keygen, file mode 600, fingerprint
python3 -m src.rsa_crypto        # OAEP limits, randomised ciphertext, tamper rejected
python3 -m src.signatures        # PSS sign/verify, tamper rejected
python3 -m src.hybrid_crypto     # file round trip, 5 bundle attacks rejected
python3 -m src.key_directory     # register users, detect a swapped key
python3 -m src.cert_utils        # real and fake self-signed certificates
python3 -m pytest -v             # 36 tests
python3 scripts/benchmark.py     # writes results/benchmark_results.csv
bash scripts/openssl_check.sh    # OpenSSL cross-check
```

## 6. Manual OpenSSL checks

```bash
# Fingerprint must equal the one shown by menu option 2
openssl pkey -pubin -in keys/dua_public.pem -outform DER | sha256sum

# Verify Dua's RSA-PSS signature with OpenSSL instead of Python
openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:max \
  -verify keys/dua_public.pem \
  -signature results/demo_output/signed_message.sig results/demo_output/signed_message.txt

# Inspect the certificate and test the trust gap
openssl x509 -in keys/dua_cert.pem -noout -subject -issuer -dates
openssl verify -CAfile keys/dua_cert.pem keys/fake_dua_cert.pem   # fails: fake cert
```

## 7. Files the system creates

| Path | Contents | In Git? |
|---|---|---|
| `keys/*_private.pem`, `keys/*_public.pem` | RSA key pairs | No (`.gitignore`) |
| `keys/*_cert.pem` | Self-signed certificates | No (`.gitignore`) |
| `data/key_directory.json` | Usernames, public key paths, fingerprints | Yes (public data only) |
| `results/demo_output/` | Signatures, bundles, decrypted files | No (`.gitignore`) |
| `results/benchmark_results.csv` | Timing results | Yes |
| `results/pytest_results.txt` | Saved test output | Yes |

## 8. Reset to a clean state

```bash
rm -f keys/*.pem
rm -rf results/demo_output
git checkout data/key_directory.json
```

New keys are created on the next run. Run menu option 9 first to register the new fingerprints. Old signatures and bundles will no longer verify.

## 9. Troubleshooting

| Problem | Cause | Fix |
|---|---|---|
| `ModuleNotFoundError: cryptography` | Virtual environment not active | `source .venv/bin/activate` |
| `No module named src` | Run from the wrong folder | `cd` to the project root first |
| `Permission denied: scripts/run_demo.sh` | Script not executable | `bash scripts/run_demo.sh` or `chmod +x scripts/*.sh` |
| `Could not load private key ...: wrong or missing passphrase` | Passphrase typo, or key made without one | Retype it, or press Enter for no passphrase |
| `Decryption failed: wrong private key or tampered ciphertext.` | Wrong user chosen, or data changed | Decrypt as the receiver (Samar) |
| `MISMATCH` in the key directory | Public key file changed after registration | Restore the real key, or re-register on purpose |
| Pasted command shows `^[[200~` | Terminal bracketed-paste glitch | Paste one line at a time, or type the command |
| `apt` hangs on a mirror | Slow regional mirror | Switch to `archive.ubuntu.com` in `/etc/apt/sources.list.d/ubuntu.sources` |

## 10. Safety rules for anyone running this

- Use synthetic test data only. Never real passwords, personal data or external targets.
- Never commit `keys/`, `*.pem`, `*.key` or `.env`. Check with `git status` before every commit.
- The certificates are for teaching only and are not trusted by any CA.
