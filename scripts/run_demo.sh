#!/usr/bin/env bash
# Dua Sameen | CMS ID: 547798 | Group 03 | CS 353 Information Security | Fall 2026
# run_demo.sh
# One command that runs the whole project: keys -> RSA-OAEP -> RSA-PSS -> tampering ->
# hybrid file encryption -> certificate -> OpenSSL cross-check -> pytest.
# Run from anywhere:  bash scripts/run_demo.sh
set -euo pipefail

cd "$(dirname "$0")/.."                      # always run from the project root
[ -f .venv/bin/activate ] && source .venv/bin/activate

section() { echo; echo "=================== $1 ==================="; }

section "PART 1: Python demo (keys, OAEP, PSS, hybrid, attacks)"
python3 -m src.main --demo

section "PART 2: Self-signed X.509 certificate"
python3 -m src.cert_utils

section "PART 3: OpenSSL cross-check"
bash scripts/openssl_check.sh

section "PART 4: Automated tests"
python3 -m pytest -q

section "DEMO COMPLETE"
