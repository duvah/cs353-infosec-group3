# Threat Model

CS 353 Information Security, Fall 2026, Group 03

## 1. Scope

This is an educational, single-machine system. Dua (sender) and Samar (receiver)
exchange messages and files; Rabia plays the attacker role. All data is synthetic.
No network service, web server or database is in scope.

## 2. Assets

| Asset | Where it lives | Property to protect |
|---|---|---|
| Private keys | `keys/<user>_private.pem` (mode 600, optional passphrase) | Confidentiality |
| Public keys | `keys/<user>_public.pem`, fingerprints in `data/key_directory.json` | Integrity, correct binding to a name |
| Messages and files | Base64 ciphertext, JSON bundles | Confidentiality, integrity |
| Signatures | Base64 `.sig` text | Integrity, authenticity, non-repudiation |
| Certificates | `keys/*_cert.pem` | Correct identity-to-key binding |

## 3. Attacker (Rabia) and assumptions

Rabia can:
- read anything sent between Dua and Samar (passive eavesdropper)
- change, replace or replay ciphertexts, signatures and bundles (active attacker)
- swap a public key file on disk or create a self-signed certificate with any name

Rabia cannot:
- read files protected by OS permissions as another user (the attacker has no root on the machine)
- break RSA-2048, SHA-256 or AES-256 by computation

Assumptions: the OS and the `cryptography`/OpenSSL libraries are trustworthy, and
the machine's random number generator (`os.urandom`) is secure.

## 4. Threats and mitigations (STRIDE)

| # | Threat | STRIDE | Attack by Rabia | Mitigation in this project | Evidence |
|---|---|---|---|---|---|
| T1 | Eavesdropping | Information disclosure | Reads the ciphertext in transit | RSA-OAEP (SHA-256) for messages; AES-256-GCM for files, AES key wrapped with RSA-OAEP | Ciphertext is random Base64; same message encrypts differently each time |
| T2 | Ciphertext tampering | Tampering | Flips one bit of a ciphertext | OAEP padding check; one generic decryption error | Menu option 11, pytest |
| T3 | Message or signature tampering | Tampering | Edits the signed message or the signature | RSA-PSS with SHA-256: any change fails verification | Option 11, `openssl pkeyutl -verify` fails |
| T4 | File bundle tampering | Tampering | Changes ciphertext, tag, nonce, encrypted key or filename in the JSON | AES-GCM tag covers ciphertext and filename (AAD); wrong key or nonce fails the tag | 5 bundle attacks rejected |
| T5 | Impersonation with a different key | Spoofing | Signs as "Dua" with Rabia's private key | Verification uses Dua's registered public key, so it fails | Option 11 |
| T6 | Public key swap (MITM) | Spoofing | Replaces `samar_public.pem` with another key | Key directory stores SHA-256 fingerprints and re-checks them before every use | `key_directory` MISMATCH |
| T7 | Fake certificate | Spoofing | Self-signs a certificate with CN=Dua | Shown as a known limitation: self-signed proves nothing; compare fingerprints out of band or use a CA | `openssl verify -CAfile` fails for the fake |
| T8 | Private key theft from disk | Information disclosure | Copies `dua_private.pem` | Created with mode 600, optional passphrase (PKCS#8, BestAvailableEncryption) | `ls -l` shows `-rw-------` |
| T9 | Private key leak through Git | Information disclosure | Searches the public GitHub repo | `.gitignore` blocks `keys/`, `*.pem`, `*.key`, `.env`; checked with fake key files | `git check-ignore`, `git ls-files` |
| T10 | Weak keys | Information disclosure | Factors a small modulus | Only 2048/3072/4096 allowed; e = 65537 | `ALLOWED_KEY_SIZES`, pytest |
| T11 | Padding oracle | Information disclosure | Learns from different error messages | Single generic error for every decryption failure | `decrypt_message` |
| T12 | Denial of service with huge input | Denial of service | Sends oversized plaintext to RSA | Size check refuses > k - 66 bytes and points to hybrid mode | 191 bytes refused |
| T13 | Replay | Repudiation / tampering | Resends an old valid signed message | Not mitigated (see Section 5) | Known limitation |

Elevation of privilege is out of scope: the system has no accounts, roles or server.

## 5. Known limitations and future work

| Limitation | Why it matters | Future fix |
|---|---|---|
| No replay protection | An old signed message still verifies | Add a timestamp or nonce inside the signed data and reject repeats |
| Self-signed certificates only | Anyone can claim any name | Use a small private CA, or a real CA in production |
| Key directory is a local JSON file | An attacker with write access could change both key and fingerprint | Sign the directory, or keep fingerprints on a separate trusted channel |
| No forward secrecy | A stolen private key decrypts all old messages | Ephemeral key exchange (ECDHE), as in TLS 1.3 |
| No key revocation or expiry checks | A leaked key stays usable | Certificate expiry checks and a revocation list |
| Single machine, no transport | Real networks add more threats | TLS for transport |
| Python memory | Keys stay in RAM until garbage collection | Hardware security module or OS keyring |

## 6. Security properties summary

| Property | How it is achieved |
|---|---|
| Confidentiality | RSA-OAEP, AES-256-GCM, file mode 600, passphrase |
| Integrity | RSA-PSS signatures, GCM authentication tag |
| Authenticity | Signatures checked against registered, fingerprinted public keys |
| Non-repudiation | Only Dua's private key can produce a signature that Dua's public key accepts |
| Availability | Out of scope (educational, offline) |

## 7. References

- RFC 8017, PKCS #1 v2.2: RSA Cryptography Specifications
- NIST SP 800-38D, GCM mode
- NIST SP 800-57 Part 1 Rev. 5, Key Management
- Microsoft, The STRIDE Threat Model
- OWASP, Threat Modeling Cheat Sheet
