# =============================================================
# pqc_dilithium.py
# ML-DSA-65 (FIPS 204) Digital Signature Module
# Replaces: RSA-PSS, ECDSA
# Security: 128-bit post-quantum security (NIST Level 3)
# =============================================================

import oqs
import os
from pathlib import Path

os.environ["OQS_PYTHON_FAULTHANDLER"] = "0"


class DilithiumSig:
    """
    Wraps ML-DSA-65 for TC packet authentication.

    HOW IT WORKS:
    1. Each node has a key pair (signing_key is secret, verify_key is public)
    2. Before sending a TC packet: sign it with your signing_key
    3. Receiver verifies signature using sender's known verify_key
    4. If verification passes: packet is authentic and unmodified
    5. If verification fails: packet is forged, replayed, or corrupted — REJECT

    WHY WE NEED THIS ON TOP OF AES-GCM:
    - AES-GCM proves the packet wasn't tampered with IN TRANSIT
    - Dilithium proves it came from a SPECIFIC AUTHENTICATED SENDER
    - This gives non-repudiation: sender can't deny sending a command
    """

    ALGORITHM = "ML-DSA-65"

    # ── Key Generation ────────────────────────────────────────
    @staticmethod
    def generate_keypair():
        """
        Generate ML-DSA-65 signing key pair.
        Returns: (verify_key_bytes, signing_key_bytes)
        verify_key is public — share with all nodes
        signing_key is secret — never leave this node
        """
        sig = oqs.Signature(DilithiumSig.ALGORITHM)
        verify_key = sig.generate_keypair()
        signing_key = sig.export_secret_key()
        sig.free()
        return verify_key, signing_key

    # ── Sign ──────────────────────────────────────────────────
    @staticmethod
    def sign(signing_key: bytes, message: bytes):
        """
        Sign a message (TC packet bytes) with this node's signing key.
        Returns: signature bytes (3293 bytes for ML-DSA-65)
        Call this BEFORE encryption.
        """
        sig = oqs.Signature(DilithiumSig.ALGORITHM, signing_key)
        signature = sig.sign(message)
        sig.free()
        return signature

    # ── Verify ────────────────────────────────────────────────
    @staticmethod
    def verify(verify_key: bytes, message: bytes, signature: bytes):
        """
        Verify a signature against the sender's known verify key.
        Returns: True if valid, False if invalid
        A False here means the packet is FORGED or TAMPERED — reject it.
        """
        sig = oqs.Signature(DilithiumSig.ALGORITHM)
        try:
            is_valid = sig.verify(message, signature, verify_key)
            sig.free()
            return is_valid
        except Exception:
            sig.free()
            return False

    # ── Save / Load keys ──────────────────────────────────────
    @staticmethod
    def save_keypair(verify_key: bytes, signing_key: bytes,
                     node_name: str, keys_dir: str = "keys"):
        """Save Dilithium key pair to disk."""
        Path(keys_dir).mkdir(exist_ok=True)
        vk_path = f"{keys_dir}/{node_name}_dilithium_vk.bin"
        sk_path = f"{keys_dir}/{node_name}_dilithium_sk.bin"
        with open(vk_path, "wb") as f:
            f.write(verify_key)
        with open(sk_path, "wb") as f:
            f.write(signing_key)
        print(f"[DILITHIUM] Keys saved: {vk_path}, {sk_path}")
        return vk_path, sk_path

    @staticmethod
    def load_verify_key(node_name: str, keys_dir: str = "keys"):
        """Load a node's public verify key."""
        with open(f"{keys_dir}/{node_name}_dilithium_vk.bin", "rb") as f:
            return f.read()

    @staticmethod
    def load_signing_key(node_name: str, keys_dir: str = "keys"):
        """Load this node's secret signing key."""
        with open(f"{keys_dir}/{node_name}_dilithium_sk.bin", "rb") as f:
            return f.read()

    # ── Full sign/verify test ─────────────────────────────────
    @staticmethod
    def full_signature_test():
        """
        Test complete sign → verify flow.
        Also tests tamper detection.
        """
        print("[DILITHIUM] Starting ML-DSA-65 signature test...")

        vk, sk = DilithiumSig.generate_keypair()
        print(f"[DILITHIUM] Verify key size  : {len(vk)} bytes")
        print(f"[DILITHIUM] Signing key size : {len(sk)} bytes")

        # Sign a sample TC packet
        message = b"TC:CMD=MODE_CHANGE:SEQ=42:TIMESTAMP=1700000000:PAYLOAD=0x02"
        signature = DilithiumSig.sign(sk, message)
        print(f"[DILITHIUM] Signature size   : {len(signature)} bytes")

        # Verify — should pass
        result = DilithiumSig.verify(vk, message, signature)
        assert result, "Verification FAILED on valid message!"
        print("[DILITHIUM] Verification of valid message: PASS")

        # Tamper with message — should FAIL
        tampered = message[:-1] + b"X"
        result_tampered = DilithiumSig.verify(vk, tampered, signature)
        assert not result_tampered, "Should have detected tampering!"
        print("[DILITHIUM] Tamper detection test: PASS (correctly rejected)")

        # Wrong key — should FAIL
        vk2, _ = DilithiumSig.generate_keypair()
        result_wrong_key = DilithiumSig.verify(vk2, message, signature)
        assert not result_wrong_key, "Should have rejected wrong key!"
        print("[DILITHIUM] Wrong key test: PASS (correctly rejected)")

        print("[DILITHIUM] All tests PASSED")
        return True


if __name__ == "__main__":
    DilithiumSig.full_signature_test()
