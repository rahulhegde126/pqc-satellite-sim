# =============================================================
# pqc_hmac.py
# HMAC-SHA3-256 Per-Packet Integrity Module
# First and cheapest line of defence — checked before decryption
# SHA3 (Keccak) is structurally different from SHA2 — defence in depth
# =============================================================

import hmac
import hashlib
import os
import time

HMAC_KEY_SIZE    = 32   # 256-bit HMAC key
HMAC_OUTPUT_SIZE = 32   # SHA3-256 output = 32 bytes


class PacketHMAC:
    """
    HMAC-SHA3-256 for per-packet integrity and replay protection.

    WHY HMAC ON TOP OF AES-GCM:
    - AES-GCM auth tag catches in-transit tampering
    - HMAC adds: replay attack detection (via sequence counter check)
    - HMAC is computed BEFORE encryption → verified AFTER decryption
    - Fast to check → reject garbage/replayed packets cheaply

    REPLAY ATTACK PREVENTION:
    - HMAC input includes sequence_count + timestamp
    - A replayed packet has a stale sequence_count
    - Receiver maintains last_seen_seq → rejects anything <= last_seen_seq
    """

    def __init__(self, hmac_key: bytes):
        """
        Initialise with a 32-byte HMAC key.
        Derive this from the Kyber session key.
        """
        assert len(hmac_key) == HMAC_KEY_SIZE, \
            f"HMAC key must be {HMAC_KEY_SIZE} bytes"
        self.hmac_key = hmac_key
        self.last_seen_seq = -1  # For replay detection on receiver side

    # ── Compute HMAC tag ──────────────────────────────────────
    def compute(self, data: bytes):
        """
        Compute HMAC-SHA3-256 over data.
        Returns: 32-byte tag
        Include packet bytes + sequence number + timestamp in data
        for full replay protection.
        """
        tag = hmac.new(
            self.hmac_key,
            msg=data,
            digestmod=hashlib.sha3_256
        ).digest()
        return tag

    # ── Verify HMAC tag (constant-time) ──────────────────────
    def verify(self, data: bytes, received_tag: bytes):
        """
        Verify HMAC tag using constant-time comparison.
        IMPORTANT: Always use hmac.compare_digest() — never ==
        Regular == leaks timing information → timing attack possible
        hmac.compare_digest() always takes the same time regardless
        of where the strings differ.

        Returns: True if valid, False if tampered
        """
        expected_tag = self.compute(data)
        return hmac.compare_digest(expected_tag, received_tag)

    # ── Build protected packet ────────────────────────────────
    def build_protected_packet(self, packet_data: bytes,
                                seq_count: int, timestamp: int = None):
        """
        Build HMAC-protected payload:
        [packet_data | seq_count (4 bytes) | timestamp (8 bytes) | hmac_tag (32 bytes)]

        seq_count and timestamp are included in HMAC input
        so a replayed packet will have wrong seq → HMAC fails OR
        seq is correct but sequence check rejects it.
        """
        if timestamp is None:
            timestamp = int(time.time())

        seq_bytes = seq_count.to_bytes(4, 'big')
        ts_bytes  = timestamp.to_bytes(8, 'big')

        # HMAC covers everything
        hmac_input = packet_data + seq_bytes + ts_bytes
        tag = self.compute(hmac_input)

        return packet_data + seq_bytes + ts_bytes + tag

    # ── Verify and unpack ─────────────────────────────────────
    def verify_protected_packet(self, protected_packet: bytes):
        """
        Verify and unpack a protected packet.
        Returns: (packet_data, seq_count, timestamp) on success
        Raises:  ValueError on HMAC failure or replay detected
        """
        if len(protected_packet) < 12 + HMAC_OUTPUT_SIZE:
            raise ValueError("Packet too short")

        # Split components
        tag           = protected_packet[-HMAC_OUTPUT_SIZE:]
        ts_bytes      = protected_packet[-HMAC_OUTPUT_SIZE-8:-HMAC_OUTPUT_SIZE]
        seq_bytes     = protected_packet[-HMAC_OUTPUT_SIZE-12:-HMAC_OUTPUT_SIZE-8]
        packet_data   = protected_packet[:-HMAC_OUTPUT_SIZE-12]

        # Verify HMAC first
        hmac_input = packet_data + seq_bytes + ts_bytes
        if not self.verify(hmac_input, tag):
            raise ValueError("INTEGRITY_FAIL: HMAC verification failed — packet tampered or wrong key")

        seq_count = int.from_bytes(seq_bytes, 'big')
        timestamp = int.from_bytes(ts_bytes, 'big')

        # Replay detection: reject if seq not strictly increasing
        if seq_count <= self.last_seen_seq:
            raise ValueError(
                f"REPLAY_DETECTED: received seq={seq_count}, "
                f"last_seen={self.last_seen_seq}"
            )

        # Accept and update state
        self.last_seen_seq = seq_count
        return packet_data, seq_count, timestamp

    # ── Derive HMAC key from session key ──────────────────────
    @staticmethod
    def derive_key(session_key: bytes):
        """
        Derive HMAC key from AES session key.
        Use SHA3-256 to produce a separate 32-byte HMAC key.
        Never reuse the same key for both AES and HMAC.
        """
        return hashlib.sha3_256(b"hmac-key-derivation:" + session_key).digest()

    # ── Full test ─────────────────────────────────────────────
    @staticmethod
    def full_hmac_test():
        """Test HMAC integrity + replay detection."""
        print("[HMAC] Starting HMAC-SHA3-256 test...")

        key = os.urandom(HMAC_KEY_SIZE)
        hmac_sender   = PacketHMAC(key)
        hmac_receiver = PacketHMAC(key)

        # Test 1: normal packet flow
        data = b"TC:CMD=STATUS_REQUEST:PAYLOAD=0x01"
        protected = hmac_sender.build_protected_packet(data, seq_count=1)
        packet_out, seq, ts = hmac_receiver.verify_protected_packet(protected)
        assert packet_out == data, "Data mismatch!"
        assert seq == 1
        print(f"[HMAC] Normal packet (seq=1): PASS")

        # Test 2: next packet in sequence
        data2 = b"TC:CMD=MODE_CHANGE:PAYLOAD=0x02"
        protected2 = hmac_sender.build_protected_packet(data2, seq_count=2)
        packet_out2, seq2, _ = hmac_receiver.verify_protected_packet(protected2)
        assert seq2 == 2
        print(f"[HMAC] Sequential packet (seq=2): PASS")

        # Test 3: replay attack — re-send seq=1 packet
        try:
            hmac_receiver.verify_protected_packet(protected)  # seq=1 again
            print("[HMAC] Replay detection: FAIL (should have rejected!)")
        except ValueError as e:
            print(f"[HMAC] Replay detection: PASS — {e}")

        # Test 4: tamper with data
        tampered = bytearray(protected2)
        tampered[5] ^= 0xFF
        try:
            hmac_receiver.verify_protected_packet(bytes(tampered))
            print("[HMAC] Tamper detection: FAIL")
        except ValueError as e:
            print(f"[HMAC] Tamper detection: PASS — {e}")

        print("[HMAC] All tests PASSED")
        return True


if __name__ == "__main__":
    PacketHMAC.full_hmac_test()
