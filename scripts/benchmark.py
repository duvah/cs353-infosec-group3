# Dua Sameen | CMS ID: 547798 | Group 03 | CS 353 Information Security | Fall 2026
# benchmark.py
# Measures (1) RSA key sizes 2048 / 3072 / 4096 and (2) direct RSA vs Hybrid AES-GCM + RSA
# on 100 B, 10 KB and 1 MB synthetic payloads. Saves results/benchmark_results.csv.
# Run:  python3 scripts/benchmark.py

import csv
import os
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # so "src" imports work from scripts/

import cryptography

from src import hybrid_crypto, key_manager, rsa_crypto, signatures

CSV_PATH = Path("results/benchmark_results.csv")
KEYGEN_RUNS = 3   # key generation is slow, especially 4096-bit
OP_RUNS = 50      # encrypt / decrypt / sign / verify are fast, so average many runs
rows = []


def average_ms(function, runs: int) -> float:
    """Run a function several times and return the average time in milliseconds."""
    times = []
    for _ in range(runs):
        start = time.perf_counter()
        function()
        times.append((time.perf_counter() - start) * 1000)
    return statistics.mean(times)


def record(test: str, key_size: int, payload: int, operation: str, ms: float, runs: int, note: str = "") -> None:
    rows.append({"test": test, "key_size": key_size, "payload_bytes": payload, "operation": operation,
                 "avg_ms": f"{ms:.3f}" if ms >= 0 else "N/A", "runs": runs, "note": note})
    shown = f"{ms:10.3f}" if ms >= 0 else "       N/A"
    print(f"  {test:<10}{key_size:>6}{payload:>11}  {operation:<22}{shown} ms   {note}")


def key_size_benchmark() -> None:
    message = os.urandom(100)
    for size in key_manager.ALLOWED_KEY_SIZES:
        keys = []
        record("keysize", size, 0, "key generation", average_ms(lambda: keys.append(key_manager.generate_key_pair(size)), KEYGEN_RUNS), KEYGEN_RUNS)
        private_key = keys[0]
        public_key = private_key.public_key()
        ciphertext = rsa_crypto.encrypt_message(public_key, message)
        signature = signatures.sign_data(private_key, message)
        record("keysize", size, 100, "OAEP encrypt", average_ms(lambda: rsa_crypto.encrypt_message(public_key, message), OP_RUNS), OP_RUNS)
        record("keysize", size, 100, "OAEP decrypt", average_ms(lambda: rsa_crypto.decrypt_message(private_key, ciphertext), OP_RUNS), OP_RUNS)
        record("keysize", size, 100, "PSS sign", average_ms(lambda: signatures.sign_data(private_key, message), OP_RUNS), OP_RUNS)
        record("keysize", size, 100, "PSS verify", average_ms(lambda: signatures.verify_signature(public_key, message, signature), OP_RUNS), OP_RUNS)
        record("keysize", size, 0, "max OAEP plaintext", -1, 0, f"{rsa_crypto.max_plaintext_bytes(size)} bytes")


def payload_benchmark() -> None:
    private_key = key_manager.generate_key_pair(2048)
    public_key = private_key.public_key()
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        for label, size in (("100 B", 100), ("10 KB", 10 * 1024), ("1 MB", 1024 * 1024)):
            data = os.urandom(size)  # random synthetic bytes, no real data
            source = folder / f"payload_{size}.bin"
            source.write_bytes(data)

            try:
                rsa_crypto.encrypt_message(public_key, data)
                record("payload", 2048, size, "direct RSA-OAEP", average_ms(lambda: rsa_crypto.encrypt_message(public_key, data), OP_RUNS), OP_RUNS)
            except ValueError:
                record("payload", 2048, size, "direct RSA-OAEP", -1, 0, f"REFUSED: {label} > 190-byte limit")

            bundle = folder / "bundle.json"
            runs = 10 if size >= 1024 * 1024 else OP_RUNS
            record("payload", 2048, size, "hybrid encrypt", average_ms(lambda: hybrid_crypto.encrypt_file(public_key, source, bundle), runs), runs)
            record("payload", 2048, size, "hybrid decrypt", average_ms(lambda: hybrid_crypto.decrypt_file(private_key, bundle, folder / "out"), runs), runs)
            assert (folder / "out" / f"decrypted_{source.name}").read_bytes() == data  # result must be identical


def main() -> None:
    print("CS 353 Group 03 benchmark")
    print(f"  Python {platform.python_version()} | cryptography {cryptography.__version__} | {platform.system()} {platform.machine()}")
    print(f"  {'test':<10}{'key':>6}{'bytes':>11}  {'operation':<22}{'average':>10}")
    key_size_benchmark()
    payload_benchmark()

    CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
    with CSV_PATH.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"  Saved {len(rows)} rows to {CSV_PATH}")
    print("  Note: timings vary between runs and machines; compare the trends, not exact numbers.")


if __name__ == "__main__":
    main()
