import csv
import os
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import (
    ec,
    ed25519,
    mldsa,
    mlkem,
    padding,
    rsa,
    x25519,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, ChaCha20Poly1305

RUNS = 101
RSA_KEYGEN_RUNS = 21

HEADER = ["part", "algorithm", "operation", "message_bytes", "run", "nanoseconds"]

MESSAGE_LENGTHS = [64, 1024, 16_384, 1_048_576]

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)

def time_runs(runs, operation, *args):
    clock = time.perf_counter_ns
    times = []
    result = None
    for _ in range(runs):
        start = clock()
        result = operation(*args)
        end = clock()
        times.append(end - start)
    return times, result

class RawWriter:

    def __init__(self, directory):
        directory.mkdir(parents=True, exist_ok=True)
        self.path = directory / "raw.csv"
        self.file = open(self.path, "w", newline="", encoding="utf-8")
        self.writer = csv.writer(self.file, lineterminator="\n")
        self.writer.writerow(HEADER)

    def record(self, part, algorithm, operation, times, message_bytes=0):
        for run, nanoseconds in enumerate(times):
            self.writer.writerow([part, algorithm, operation, message_bytes, run, nanoseconds])
        self.file.flush()
        middle = sorted(times[1:])[len(times[1:]) // 2]
        label = f"{part:9} {algorithm:18} {operation:11}"
        if part == "aead":
            label += f" {message_bytes:>8} B"
        print(f"{label}  {len(times):3} runs, median {middle / 1e6:12.4f} ms", flush=True)

    def close(self):
        self.file.close()

def rsa_keygen(key_size):
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)

def rsa_encapsulate(public_key):
    secret = os.urandom(32)
    return secret, public_key.encrypt(secret, OAEP)

def rsa_decapsulate(private_key, ciphertext):
    return private_key.decrypt(ciphertext, OAEP)

def ecdh_encapsulate(public_key, curve):
    ephemeral = ec.generate_private_key(curve)
    secret = ephemeral.exchange(ec.ECDH(), public_key)
    ciphertext = ephemeral.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    return secret, ciphertext

def ecdh_decapsulate(private_key, curve, ciphertext):
    ephemeral_public = ec.EllipticCurvePublicKey.from_encoded_point(curve, ciphertext)
    return private_key.exchange(ec.ECDH(), ephemeral_public)

def x25519_encapsulate(public_key):
    ephemeral = x25519.X25519PrivateKey.generate()
    secret = ephemeral.exchange(public_key)
    return secret, ephemeral.public_key().public_bytes_raw()

def x25519_decapsulate(private_key, ciphertext):
    ephemeral_public = x25519.X25519PublicKey.from_public_bytes(ciphertext)
    return private_key.exchange(ephemeral_public)

def mlkem_encapsulate(public_key):
    return public_key.encapsulate()

def mlkem_decapsulate(private_key, ciphertext):
    return private_key.decapsulate(ciphertext)

def kem_algorithms():
    algorithms = []
    for bits in (3072, 7680):
        algorithms.append(
            (
                f"RSA-OAEP-{bits}",
                RSA_KEYGEN_RUNS,
                (rsa_keygen, bits),
                rsa_encapsulate,
                rsa_decapsulate,
            )
        )
    for name, curve in (
        ("ECDH-P-256", ec.SECP256R1()),
        ("ECDH-P-384", ec.SECP384R1()),
        ("ECDH-P-521", ec.SECP521R1()),
    ):
        algorithms.append(
            (
                name,
                RUNS,
                (ec.generate_private_key, curve),
                lambda public_key, curve=curve: ecdh_encapsulate(public_key, curve),
                lambda private_key, ct, curve=curve: ecdh_decapsulate(private_key, curve, ct),
            )
        )
    algorithms.append(
        ("X25519", RUNS, (x25519.X25519PrivateKey.generate,), x25519_encapsulate, x25519_decapsulate)
    )
    algorithms.append(
        (
            "ML-KEM-768",
            RUNS,
            (mlkem.MLKEM768PrivateKey.generate,),
            mlkem_encapsulate,
            mlkem_decapsulate,
        )
    )
    algorithms.append(
        (
            "ML-KEM-1024",
            RUNS,
            (mlkem.MLKEM1024PrivateKey.generate,),
            mlkem_encapsulate,
            mlkem_decapsulate,
        )
    )
    return algorithms

def benchmark_kem(out):
    for name, keygen_runs, keygen, encapsulate, decapsulate in kem_algorithms():
        keygen_function, *keygen_args = keygen

        times, _ = time_runs(keygen_runs, keygen_function, *keygen_args)
        out.record("kem", name, "keygen", times)

        private_key = keygen_function(*keygen_args)
        public_key = private_key.public_key()

        times, (secret, ciphertext) = time_runs(RUNS, encapsulate, public_key)
        out.record("kem", name, "encapsulate", times)
        assert decapsulate(private_key, ciphertext) == secret, name

        secret, ciphertext = encapsulate(public_key)
        times, recovered = time_runs(RUNS, decapsulate, private_key, ciphertext)
        out.record("kem", name, "decapsulate", times)
        assert recovered == secret, name

def signature_algorithms():
    algorithms = []
    for bits in (3072, 7680):
        algorithms.append(
            (
                f"RSA-PSS-{bits}",
                RSA_KEYGEN_RUNS,
                (rsa_keygen, bits),
                lambda key, message: key.sign(message, PSS, hashes.SHA256()),
                lambda key, signature, message: key.verify(
                    signature, message, PSS, hashes.SHA256()
                ),
            )
        )
    for name, curve, hash_algorithm in (
        ("ECDSA-P-256", ec.SECP256R1(), hashes.SHA256()),
        ("ECDSA-P-384", ec.SECP384R1(), hashes.SHA384()),
        ("ECDSA-P-521", ec.SECP521R1(), hashes.SHA512()),
    ):
        ecdsa = ec.ECDSA(hash_algorithm)
        algorithms.append(
            (
                name,
                RUNS,
                (ec.generate_private_key, curve),
                lambda key, message, ecdsa=ecdsa: key.sign(message, ecdsa),
                lambda key, signature, message, ecdsa=ecdsa: key.verify(signature, message, ecdsa),
            )
        )
    for name, generate in (
        ("Ed25519", ed25519.Ed25519PrivateKey.generate),
        ("ML-DSA-44", mldsa.MLDSA44PrivateKey.generate),
        ("ML-DSA-65", mldsa.MLDSA65PrivateKey.generate),
        ("ML-DSA-87", mldsa.MLDSA87PrivateKey.generate),
    ):
        algorithms.append(
            (
                name,
                RUNS,
                (generate,),
                lambda key, message: key.sign(message),
                lambda key, signature, message: key.verify(signature, message),
            )
        )
    return algorithms

def benchmark_signatures(out):
    message = os.urandom(1024)

    for name, keygen_runs, keygen, sign, verify in signature_algorithms():
        keygen_function, *keygen_args = keygen

        times, _ = time_runs(keygen_runs, keygen_function, *keygen_args)
        out.record("signature", name, "keygen", times)

        private_key = keygen_function(*keygen_args)
        public_key = private_key.public_key()

        times, signature = time_runs(RUNS, sign, private_key, message)
        out.record("signature", name, "sign", times)
        verify(public_key, signature, message)

        signature = sign(private_key, message)
        times, _ = time_runs(RUNS, verify, public_key, signature, message)
        out.record("signature", name, "verify", times)

AEAD_ALGORITHMS = [
    ("AES-128-GCM", AESGCM, 16),
    ("AES-256-GCM", AESGCM, 32),
    ("ChaCha20-Poly1305", ChaCha20Poly1305, 32),
    ("AES-256-GCM-SIV", AESGCMSIV, 32),
]

def benchmark_aead(out):
    clock = time.perf_counter_ns
    for name, cipher_class, key_bytes in AEAD_ALGORITHMS:
        for message_bytes in MESSAGE_LENGTHS:
            key = os.urandom(key_bytes)
            message = os.urandom(message_bytes)
            cipher = cipher_class(key)

            times = []
            for _ in range(RUNS):
                nonce = os.urandom(12)
                start = clock()
                ciphertext = cipher.encrypt(nonce, message, None)
                end = clock()
                times.append(end - start)
            out.record("aead", name, "encrypt", times, message_bytes)
            assert cipher.decrypt(nonce, ciphertext, None) == message, name

            nonce = os.urandom(12)
            ciphertext = cipher.encrypt(nonce, message, None)
            times = []
            for _ in range(RUNS):
                start = clock()
                plaintext = cipher.decrypt(nonce, ciphertext, None)
                end = clock()
                times.append(end - start)
            out.record("aead", name, "decrypt", times, message_bytes)
            assert plaintext == message, name

def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python my_project.py OUTPUT_DIRECTORY")
    out = RawWriter(Path(sys.argv[1]))
    print(f"Writing {out.path}", flush=True)
    started = time.perf_counter()
    try:
        benchmark_kem(out)
        benchmark_signatures(out)
        benchmark_aead(out)
    finally:
        out.close()
    print(f"Finished in {time.perf_counter() - started:.0f} s", flush=True)

if __name__ == "__main__":
    main()
