# =============================================================
# tc_packet.py
# CCSDS-inspired Telecommand / Telemetry packet builder
# Binary format using Python struct — similar to real space packets
# =============================================================

import struct
import time
import zlib
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from protocol.constants import (
    TC_VERSION, TC_PACKET_TYPE, CMD_NAMES,
    CMD_STATUS_REQUEST, CMD_MODE_CHANGE,
    CMD_TELEMETRY_REQ, CMD_EMERGENCY_STOP
)

# ── TC Packet binary layout ───────────────────────────────────
# Offset  Size  Field
# 0       1     version        (0x01)
# 1       1     packet_type    (0x01=TC, 0x02=TM)
# 2       2     seq_count      (uint16, big-endian)
# 4       8     timestamp      (uint64 unix seconds)
# 12      1     command_id     (see CMD_* constants)
# 13      1     payload_len    (0-255 bytes)
# 14      N     payload        (variable)
# 14+N    4     crc32          (over all preceding bytes)
# TOTAL = 18 + payload_len bytes (minimum 18 with empty payload)

TC_HEADER_FMT    = '>BBHQBBs'   # just for reference
TC_FIXED_HEADER  = 14           # bytes before payload
TC_CRC_SIZE      = 4            # bytes after payload
TC_MIN_SIZE      = TC_FIXED_HEADER + TC_CRC_SIZE  # 18 bytes minimum


class TCPacket:
    """
    Build and parse TC (Telecommand) packets.
    Binary format inspired by CCSDS space data protocol.
    """

    def __init__(self, seq_count: int, command_id: int,
                 payload: bytes = b"", timestamp: int = None):
        self.version     = TC_VERSION
        self.packet_type = TC_PACKET_TYPE
        self.seq_count   = seq_count
        self.timestamp   = timestamp if timestamp else int(time.time())
        self.command_id  = command_id
        self.payload     = payload

    def build(self) -> bytes:
        """
        Serialise packet to bytes.
        Returns raw bytes ready for HMAC + signing + encryption.
        """
        payload_len = len(self.payload)
        # Pack fixed header
        header = struct.pack(
            '>BBHQBBs' if payload_len > 0 else '>BBHQBB',
            self.version,
            self.packet_type,
            self.seq_count,
            self.timestamp,
            self.command_id,
            payload_len,
            *([self.payload] if payload_len > 0 else [])
        )
        if payload_len == 0:
            raw = header
        else:
            raw = header  # payload already packed in '>BBHQBBs'

        # Repack cleanly without the 's' trick
        raw = struct.pack('>BBHQBB', 
            self.version, self.packet_type,
            self.seq_count, self.timestamp,
            self.command_id, payload_len
        ) + self.payload

        # Append CRC-32 over everything
        crc = zlib.crc32(raw) & 0xFFFFFFFF
        return raw + struct.pack('>I', crc)

    @staticmethod
    def parse(data: bytes):
        """
        Parse raw bytes back into a TCPacket object.
        Verifies CRC before returning.
        Raises ValueError if CRC fails or packet too short.
        """
        if len(data) < TC_MIN_SIZE:
            raise ValueError(f"Packet too short: {len(data)} < {TC_MIN_SIZE}")

        # Verify CRC
        received_crc  = struct.unpack('>I', data[-TC_CRC_SIZE:])[0]
        computed_crc  = zlib.crc32(data[:-TC_CRC_SIZE]) & 0xFFFFFFFF
        if received_crc != computed_crc:
            raise ValueError(
                f"CRC FAIL: got {received_crc:#010x}, "
                f"expected {computed_crc:#010x}"
            )

        # Parse fixed header
        version, pkt_type, seq_count, timestamp, command_id, payload_len = \
            struct.unpack('>BBHQBB', data[:TC_FIXED_HEADER])

        # Extract payload
        payload_start = TC_FIXED_HEADER
        payload_end   = payload_start + payload_len
        payload       = data[payload_start:payload_end]

        pkt = TCPacket(
            seq_count  = seq_count,
            command_id = command_id,
            payload    = payload,
            timestamp  = timestamp
        )
        pkt.version     = version
        pkt.packet_type = pkt_type
        return pkt

    def to_dict(self) -> dict:
        """Human-readable dict for logging."""
        return {
            "version"    : hex(self.version),
            "type"       : "TC" if self.packet_type == 0x01 else "TM",
            "seq"        : self.seq_count,
            "timestamp"  : self.timestamp,
            "command"    : CMD_NAMES.get(self.command_id, hex(self.command_id)),
            "payload_len": len(self.payload),
            "payload_hex": self.payload.hex() if self.payload else ""
        }

    def __repr__(self):
        d = self.to_dict()
        return (f"TCPacket[seq={d['seq']} cmd={d['command']} "
                f"ts={d['timestamp']} payload={d['payload_hex'][:16]}]")


class TMPacket:
    """
    Telemetry response packet sent from MCC back to SAT-NODE.
    Simpler structure: status + echo of TC seq + message.
    """
    STATUS_OK      = 0x00
    STATUS_REJECT  = 0x01
    STATUS_ERROR   = 0x02

    STATUS_NAMES = {
        0x00: "ACCEPTED",
        0x01: "REJECTED",
        0x02: "ERROR"
    }

    def __init__(self, tc_seq: int, status: int,
                 message: str = "", timestamp: int = None):
        self.tc_seq    = tc_seq
        self.status    = status
        self.message   = message.encode() if isinstance(message, str) else message
        self.timestamp = timestamp if timestamp else int(time.time())

    def build(self) -> bytes:
        msg_len = len(self.message)
        raw = struct.pack('>HBQBs' if msg_len > 0 else '>HBQB',
            self.tc_seq, self.status,
            self.timestamp, msg_len,
            *([self.message] if msg_len > 0 else [])
        )
        # Clean repack
        raw = struct.pack('>HBQB',
            self.tc_seq, self.status,
            self.timestamp, msg_len
        ) + self.message
        crc = zlib.crc32(raw) & 0xFFFFFFFF
        return raw + struct.pack('>I', crc)

    @staticmethod
    def parse(data: bytes):
        if len(data) < 14:
            raise ValueError("TM packet too short")
        received_crc = struct.unpack('>I', data[-4:])[0]
        computed_crc = zlib.crc32(data[:-4]) & 0xFFFFFFFF
        if received_crc != computed_crc:
            raise ValueError("TM CRC FAIL")
        tc_seq, status, timestamp, msg_len = struct.unpack('>HBQB', data[:12])
        message = data[12:12+msg_len]
        return TMPacket(tc_seq, status, message.decode(), timestamp)

    def __repr__(self):
        status_name = self.STATUS_NAMES.get(self.status, "UNKNOWN")
        return (f"TMPacket[tc_seq={self.tc_seq} "
                f"status={status_name} msg={self.message.decode()[:30]}]")


def test_packets():
    print("[TC_PACKET] Testing TC packet build/parse...")

    # Build a TC packet
    pkt = TCPacket(
        seq_count  = 42,
        command_id = CMD_MODE_CHANGE,
        payload    = b"\x02\x00\x01"
    )
    raw = pkt.build()
    print(f"  Built TC packet  : {len(raw)} bytes")
    print(f"  Raw hex          : {raw.hex()}")

    # Parse it back
    parsed = TCPacket.parse(raw)
    assert parsed.seq_count  == 42
    assert parsed.command_id == CMD_MODE_CHANGE
    assert parsed.payload    == b"\x02\x00\x01"
    print(f"  Parsed back      : {parsed}")
    print(f"  Dict             : {parsed.to_dict()}")

    # CRC tamper test
    tampered = bytearray(raw)
    tampered[5] ^= 0xFF
    try:
        TCPacket.parse(bytes(tampered))
        print("  CRC tamper test  : FAIL")
    except ValueError as e:
        print(f"  CRC tamper test  : PASS ({e})")

    # TM packet
    tm = TMPacket(tc_seq=42, status=TMPacket.STATUS_OK,
                  message="Command accepted: MODE_CHANGE executed")
    tm_raw = tm.build()
    tm_parsed = TMPacket.parse(tm_raw)
    print(f"  TM packet        : {tm_parsed}")
    print("[TC_PACKET] All tests PASSED")


if __name__ == "__main__":
    test_packets()
