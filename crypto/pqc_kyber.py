# =============================================================
# pqc_kyber.py
# ML-KEM-1024 (FIPS 203) Key Encapsulation Module
# Replaces: RSA / ECDH key exchange
# Security: 256-bit post-quantum security level
# =============================================================

import oqs
import os
import json
import time
from pathlib import Path

# Suppress faulthandler noise
os.environ["OQS_PYTHON_FAULTHANDLER"] = "0"


class KyberKEM:
    """
    Wraps ML-KEM-1024 for satellite session key exchange.

    HOW IT WORKS:
    1. Receiver (MCC) generates key pair → shares public key
    2. Sender (SAT-NODE) encapsulates → gets (ciphertext, shared_secret)
    3. Sender sends ciphertext to MCC
    4. MCC decapsulates ciphertext → recovers same shared_secret
    5. Both sides now have identical 256-bit key — never sent over network
    """

    ALGORITHM = "ML-KEM-1024"

    # ── Key Generation ────────────────────────────────────────
    @staticmethod
    def generate_keypair():
        """
        Generate a ML-KEM-1024 key pair.
        Returns: (public_key_bytes, secret_key_bytes)
        Call this on the RECEIVER side (MCC).
        """
        kem = oqs.KeyEncapsulation(KyberKEM.ALGORITHM)
        public_key = kem.generate_keypair()
        secret_key = kem.export_secret_key()
        kem.free()
        return public_key, secret_key

    # ── Encapsulation (Sender side — SAT-NODE) ────────────────
    @staticmethod
    def encapsulate(public_key: bytes):
        """
        Given receiver's public key, produce:
          - ciphertext : send this to the receiver over network
          - shared_secret : keep this, use to derive AES key
        Never send shared_secret over the network.
        """
        kem = oqs.KeyEncapsulation(KyberKEM.ALGORITHM)
        ciphertext, shared_secret = kem.encap_secret(public_key)
        kem.free()
        return ciphertext, shared_secret

    # ── Decapsulation (Receiver side — MCC) ───────────────────
    @staticmethod
    def decapsulate(secret_key: bytes, ciphertext: bytes):
        """
        Given our secret key and received ciphertext,
        recover the shared_secret the sender derived.
        Both sides now have the same 256-bit secret.
        """
        kem = oqs.KeyEncapsulation(KyberKEM.ALGORITHM, secret_key)
        shared_secret = kem.decap_secret(ciphertext)
        kem.free()
        return shared_secret

    # ── Save / Load keys ──────────────────────────────────────
    @staticmethod
    def save_keypair(public_key: bytes, secret_key: bytes,
                     node_name: str, keys_dir: str = "keys"):
        """Save key pair to disk for a node."""
        Path(keys_dir).mkdir(exist_ok=True)
        pk_path = f"{keys_dir}/{node_name}_kyber_pk.bin"
        sk_path = f"{keys_dir}/{node_name}_kyber_sk.bin"
        with open(pk_path, "wb") as f:
            f.write(public_key)
        with open(sk_path, "wb") as f:
            f.write(secret_key)
        print(f"[KYBER] Keys saved: {pk_path}, {sk_path}")
        return pk_path, sk_path

    @staticmethod
    def load_public_key(node_name: str, keys_dir: str = "keys"):
        """Load a node's public key from disk."""
        pk_path = f"{keys_dir}/{node_name}_kyber_pk.bin"
        with open(pk_path, "rb") as f:
            return f.read()

    @staticmethod
    def load_secret_key(node_name: str, keys_dir: str = "keys"):
        """Load a node's secret key from disk."""
        sk_path = f"{keys_dir}/{node_name}_kyber_sk.bin"
        with open(sk_path, "rb") as f:
            return f.read()

    # ── Full handshake (for testing) ─────────────────────────
    @staticmethod
    def full_handshake_test():
        """
        Simulates complete key exchange between two nodes.
        Both should end up with identical shared_secret.
        """
        print("[KYBER] Starting ML-KEM-1024 handshake test...")

        # MCC generates key pair
        pk, sk = KyberKEM.generate_keypair()
        print(f"[KYBER] MCC public key size  : {len(pk)} bytes")
        print(f"[KYBER] MCC secret key size  : {len(sk)} bytes")

        # SAT-NODE encapsulates
        ciphertext, shared_secret_sender = KyberKEM.encapsulate(pk)
        print(f"[KYBER] Ciphertext size      : {len(ciphertext)} bytes")
        print(f"[KYBER] Shared secret (sender): {shared_secret_sender.hex()[:32]}...")

        # MCC decapsulates
        shared_secret_receiver = KyberKEM.decapsulate(sk, ciphertext)
        print(f"[KYBER] Shared secret (recvr): {shared_secret_receiver.hex()[:32]}...")

        # Verify they match
        assert shared_secret_sender == shared_secret_receiver, \
            "HANDSHAKE FAILED: shared secrets do not match!"
        print("[KYBER] Handshake SUCCESS: both sides have identical shared secret")
        return True


if __name__ == "__main__":
    KyberKEM.full_handshake_test()
