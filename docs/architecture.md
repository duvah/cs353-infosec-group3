# Architecture and Design

CS 353 Information Security, Fall 2026, Group 03

## 1. Component diagram

```
                     +--------------------------------------------+
                     |  src/main.py  (menu CLI, --demo mode)       |
                     |  no crypto of its own: only calls modules   |
                     +----+-------+-------+-------+-------+-------+
                          |       |       |       |       |
        +-----------------+  +----+   +---+   +---+---+   +-----------+
        v                    v        v       v       v               v
 +-------------+  +-------------+ +-----------+ +-------------+ +-----------+
 | key_manager |  | rsa_crypto  | | signatures| | hybrid_     | | cert_utils|
 | keygen      |  | RSA-OAEP    | | RSA-PSS   | | crypto      | | X.509 v3  |
 | PEM, 600    |  | SHA-256     | | SHA-256   | | AES-256-GCM | | self-     |
 | fingerprint |  | 190-B limit | |           | | + RSA-OAEP  | | signed    |
 +------+------+  +------^------+ +-----------+ +------+------+ +-----------+
        |                |                             |
        |                +-------- reuses -------------+
        v
 +--------------+        All cryptography comes from the vetted
 | key_directory|        `cryptography` library (OpenSSL backend).
 | JSON: user ->|        No custom RSA/AES maths anywhere.
 | pubkey + SHA |
 +--------------+

 Storage:  keys/        private + public PEM, certificates   (git-ignored)
           data/        synthetic samples, key_directory.json (public only)
           results/     benchmark CSV, pytest output, screenshots
```

## 2. Module responsibilities

| Module | Responsibility | Main functions |
|---|---|---|
| `key_manager.py` | Create, save, load RSA keys; fingerprints | `generate_key_pair`, `save_private_key`, `load_private_key`, `public_key_fingerprint`, `create_user_keys` |
| `rsa_crypto.py` | Short-message confidentiality | `encrypt_message`, `decrypt_message`, `max_plaintext_bytes`, `tamper_ciphertext` |
| `signatures.py` | Integrity, authenticity, non-repudiation | `sign_data`, `verify_signature` |
| `hybrid_crypto.py` | Confidentiality + integrity for files of any size | `encrypt_file`, `decrypt_file`, `tamper_bundle` |
| `key_directory.py` | Bind usernames to public keys, detect key swaps | `register_user`, `verify_user`, `lookup_public_key` |
| `cert_utils.py` | Standard identity-to-key binding (educational) | `create_self_signed_cert`, `describe_cert`, `verify_self_signed` |
| `main.py` | User interface, demo, attack simulation | `MENU`, `run_demo`, `attack_menu`, `key_size_menu` |

## 3. Data flows

### 3.1 Encryption (Dua -> Samar), RSA-OAEP

```
 Dua                                                         Samar
  | message (<= 190 bytes)                                      |
  | lookup_public_key("samar")  -- fingerprint re-checked       |
  | encrypt_message(Samar PUBLIC key)                           |
  |   size check -> OAEP(SHA-256, MGF1-SHA-256, random seed)    |
  |   -> RSA -> Base64 text  ---------------------------------> |
  |                                     decrypt_message(Samar PRIVATE key)
  |                                     wrong key / 1 bit changed -> one generic error
```

### 3.2 Digital signature (Dua signs, Samar verifies), RSA-PSS

```
 Dua                                                         Samar
  | sign_data(Dua PRIVATE key, message)                         |
  |   SHA-256(message) -> PSS(random max salt) -> RSA           |
  |   message + Base64 signature  ----------------------------> |
  |                                 verify_signature(Dua PUBLIC key, message, sig)
  |                                 -> (True, "VALID") or (False, reason), never crashes
```

### 3.3 Hybrid file encryption, AES-256-GCM + RSA-OAEP

```
 file ----> [fresh AES-256 key K] + [fresh 12-byte nonce N]
              |
              +--> AES-GCM(K, N, file, AAD = filename) --> ciphertext + 16-byte tag
              +--> RSA-OAEP(Samar PUBLIC key, K)        --> encrypted_key
                                       |
         bundle.json { algorithm, original_filename, encrypted_key, nonce, ciphertext_and_tag }
                                       |
 Samar: RSA-OAEP decrypt K with PRIVATE key --> AES-GCM decrypt + tag check --> file
        any changed bit in ciphertext, tag, nonce, key or filename --> refused
```

### 3.4 Key directory and certificate trust

```
 register_user(name, public.pem) --> data/key_directory.json
        { key path, key size, SHA-256 fingerprint, time }   (private keys refused)

 lookup_public_key(name): re-hash file on disk == stored fingerprint ?  yes -> use key
                                                                      no  -> refuse (MITM)

 create_self_signed_cert(Dua key, "Dua"): subject = issuer = CN=Dua, ca=False, SHA-256
   Anyone can self-sign any name -> trust needs a CA or an out-of-band fingerprint check.
```

## 4. Design decisions

| Decision | Choice | Reason |
|---|---|---|
| Library | `cryptography` (OpenSSL backend) | Vetted, maintained; no hand-written crypto maths |
| Default key size | RSA-2048, with 3072 and 4096 options | 2048 gives about 112-bit security (NIST SP 800-57); 3072 gives 128-bit for longer-term use |
| Public exponent | e = 65537 | Standard, fast public operations, avoids small-exponent attacks |
| Encryption padding | OAEP with SHA-256 | Randomised and non-malleable; textbook RSA is deterministic and malleable |
| Signature padding | PSS with SHA-256, maximum salt | Randomised, provably secure; preferred over PKCS#1 v1.5 for new designs (RFC 8017) |
| Large data | Hybrid AES-256-GCM + RSA-OAEP | RSA is slow and capped at 190 bytes; GCM adds tamper detection |
| Nonce | 12 random bytes, new key per file | GCM is designed for 96-bit nonces; never reused with the same key |
| Private key storage | PKCS#8 PEM, created with mode 600, optional passphrase | Only the owner can read; passphrase protects a copied file |
| Error handling | One generic decryption error; signatures return (bool, reason) | Avoids padding-oracle style information leaks; no crashes in the demo |
| Encoding | Base64 text, JSON bundles | Printable, copyable, easy to inspect in a viva |
| Interface | Menu-driven CLI, no web framework | Every line is explainable; matches lab style |
| Secrets in Git | `.gitignore` blocks keys, PEM, certificates, `.env` | Defence in depth; tested with fake key files |

## 5. Verification layers

1. Module self-checks (`python3 -m src.<module>`)
2. Interactive menu and `--demo` mode, including option 11 (attack simulation)
3. 36 automated pytest tests (`pytest -v`)
4. Independent OpenSSL cross-check (`scripts/openssl_check.sh`)
5. Benchmark (`scripts/benchmark.py`)
