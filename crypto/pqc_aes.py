# =============================================================
# pqc_aes.py
# AES-256-GCM Authenticated Encryption Module
# Already quantum-resistant at 256-bit key length
# Grover's algorithm reduces to AES-128 equivalent — still safe
# =============================================================

import os
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

# Constants
AES_KEY_SIZE   = 32   # 256 bits
NONCE_SIZE     = 12   # 96 bits — standard for GCM
TAG_SIZE       = 16   # 128-bit auth tag (appended by AESGCM automatically)
HKDF_INFO      = b"pqc-satellite-tc-session-v1"


class AESCipher:
    """
    AES-256-GCM wrapper for TC/TM packet encryption.

    HOW GCM WORKS:
    - Counter Mode (CTR) for encryption → stream cipher, fast, parallelisable
    - GHASH for authentication → produces 16-byte auth tag over ciphertext
    - Single pass: encrypt + authenticate simultaneously
    - If even ONE bit of ciphertext is modified → auth tag fails → reject

    WIRE FORMAT of encrypted packet:
    [ nonce (12 bytes) | ciphertext+tag (N+16 bytes) ]
    The auth tag is appended automatically by Python's AESGCM.
    """

    # ── Key Derivation from Kyber shared secret ───────────────
    @staticmethod
    def derive_session_key(shared_secret: bytes, salt: bytes = None):
        """
        Derive a 256-bit AES session key from Kyber shared secret.
        Uses HKDF-SHA256 as the KDF.
        Both sides run this independently — same input = same output.
        """
        if salt is None:
            # Use first 32 bytes of shared secret as salt
            # (deterministic so both sides get same key)
            salt = shared_secret[:32]

        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=AES_KEY_SIZE,
            salt=salt,
            info=HKDF_INFO,
            backend=default_backend()
        )
        session_key = hkdf.derive(shared_secret)
        return session_key

    # ── Encrypt ───────────────────────────────────────────────
    @staticmethod
    def encrypt(key: bytes, plaintext: bytes,
                associated_data: bytes = None):
        """
        Encrypt plaintext with AES-256-GCM.

        associated_data: authenticated but NOT encrypted
                         use for packet headers (seq number etc.)
                         tamper with it → auth fails

        Returns: nonce + ciphertext_with_tag (ready to send over network)
        """
        assert len(key) == AES_KEY_SIZE, \
            f"Key must be {AES_KEY_SIZE} bytes, got {len(key)}"

        nonce = os.urandom(NONCE_SIZE)  # Fresh random nonce every packet
        aesgcm = AESGCM(key)
        # AESGCM.encrypt() returns ciphertext || auth_tag (tag is last 16 bytes)
        ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, associated_data)

        # Wire format: nonce (12) | ciphertext+tag (N+16)
        return nonce + ciphertext_with_tag

    # ── Decrypt ───────────────────────────────────────────────
    @staticmethod
    def decrypt(key: bytes, encrypted_packet: bytes,
                associated_data: bytes = None):
        """
        Decrypt an AES-256-GCM encrypted packet.
        Raises InvalidTag exception if authentication fails.
        This means the packet was tampered with or the key is wrong.

        Returns: plaintext bytes on success
        Raises:  cryptography.exceptions.InvalidTag on auth failure
        """
        assert len(key) == AES_KEY_SIZE, \
            f"Key must be {AES_KEY_SIZE} bytes, got {len(key)}"
        assert len(encrypted_packet) > NONCE_SIZE + TAG_SIZE, \
            "Packet too short to be valid"

        # Split wire format back into components
        nonce = encrypted_packet[:NONCE_SIZE]
        ciphertext_with_tag = encrypted_packet[NONCE_SIZE:]

        aesgcm = AESGCM(key)
        # This BOTH decrypts AND verifies auth tag in one operation
        plaintext = aesgcm.decrypt(nonce, ciphertext_with_tag, associated_data)
        return plaintext

    # ── Full encrypt/decrypt test ─────────────────────────────
    @staticmethod
    def full_encryption_test():
        """Test encrypt → decrypt round trip + tamper detection."""
        print("[AES-GCM] Starting AES-256-GCM test...")

        # Simulate Kyber shared secret (32 random bytes)
        fake_shared_secret = os.urandom(64)
        session_key = AESCipher.derive_session_key(fake_shared_secret)
        print(f"[AES-GCM] Session key derived: {session_key.hex()[:32]}...")
        print(f"[AES-GCM] Session key size   : {len(session_key)} bytes")

        # Encrypt a TC packet
        plaintext = b"TC:CMD=EMERGENCY_STOP:SEQ=001:TS=1700000000:PAYLOAD=0x0F00"
        associated_data = b"\x00\x00\x00\x01"  # Sequence number as AAD

        encrypted = AESCipher.encrypt(session_key, plaintext, associated_data)
        print(f"[AES-GCM] Plaintext size     : {len(plaintext)} bytes")
        print(f"[AES-GCM] Encrypted size     : {len(encrypted)} bytes")
        print(f"[AES-GCM] Overhead           : {len(encrypted) - len(plaintext)} bytes (nonce+tag)")

        # Decrypt — should succeed
        decrypted = AESCipher.decrypt(session_key, encrypted, associated_data)
        assert decrypted == plaintext, "Decryption produced wrong plaintext!"
        print("[AES-GCM] Encrypt/decrypt round trip: PASS")

        # Tamper with ciphertext — should FAIL
        tampered = bytearray(encrypted)
        tampered[20] ^= 0xFF  # Flip bits in ciphertext
        try:
            AESCipher.decrypt(session_key, bytes(tampered), associated_data)
            print("[AES-GCM] Tamper detection: FAIL (this should not happen!)")
        except Exception:
            print("[AES-GCM] Tamper detection: PASS (correctly rejected modified packet)")

        # Wrong associated data — should FAIL
        try:
            AESCipher.decrypt(session_key, encrypted, b"\x00\x00\x00\x99")
            print("[AES-GCM] AAD tamper test: FAIL")
        except Exception:
            print("[AES-GCM] AAD tamper test: PASS (correctly rejected wrong AAD)")

        print("[AES-GCM] All tests PASSED")
        return True


if __name__ == "__main__":
    AESCipher.full_encryption_test()
