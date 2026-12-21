#!/usr/bin/env bash
# Dua Sameen | CMS ID: 547798 | Group 03 | CS 353 Information Security | Fall 2026
# openssl_check.sh
# Independent cross-check: OpenSSL (a separate implementation) inspects and verifies
# what our Python code produced. Run from the project root:  bash scripts/openssl_check.sh
set -euo pipefail

OUT=results/demo_output
mkdir -p "$OUT"

# Make sure the inputs exist (keys, a signed message, a certificate)
python3 -m src.signatures > /dev/null
python3 -m src.cert_utils > /dev/null

echo "== 1. Inspect Dua's public key =="
openssl rsa -pubin -in keys/dua_public.pem -noout -text | head -2

echo "== 2. Fingerprint: Python vs OpenSSL =="
PY_FP=$(python3 -c "from src.key_manager import *; print(public_key_fingerprint(load_public_key('keys/dua_public.pem')))")
SSL_FP=$(openssl pkey -pubin -in keys/dua_public.pem -outform DER | sha256sum | cut -d' ' -f1)
echo "  Python : $PY_FP"
echo "  OpenSSL: $SSL_FP"
[ "$PY_FP" = "$SSL_FP" ] && echo "  MATCH" || echo "  MISMATCH"

echo "== 3. OpenSSL verifies Dua's RSA-PSS signature =="
PSS="-sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:max"
echo -n "  Original message, Dua's key : "
openssl dgst $PSS -verify keys/dua_public.pem -signature $OUT/signed_message.sig $OUT/signed_message.txt 2>/dev/null || true
sed 's/final/draft/' $OUT/signed_message.txt > $OUT/tampered_message.txt
echo -n "  Tampered message            : "
openssl dgst $PSS -verify keys/dua_public.pem -signature $OUT/signed_message.sig $OUT/tampered_message.txt 2>/dev/null || true
echo -n "  Rabia's key (wrong key)     : "
openssl dgst $PSS -verify keys/rabia_public.pem -signature $OUT/signed_message.sig $OUT/signed_message.txt 2>/dev/null || true

echo "== 4. Inspect and verify the self-signed X.509 certificate =="
openssl x509 -in keys/dua_cert.pem -noout -subject -issuer -dates
openssl x509 -in keys/dua_cert.pem -noout -text | grep -E "Signature Algorithm|Public-Key" | head -2
echo -n "  Trusting Dua's real cert -> "; openssl verify -CAfile keys/dua_cert.pem keys/dua_cert.pem 2>&1 | tail -1
echo -n "  Rabia's fake 'Dua' cert  -> "; openssl verify -CAfile keys/dua_cert.pem keys/fake_dua_cert.pem 2>&1 | tail -1 || true
