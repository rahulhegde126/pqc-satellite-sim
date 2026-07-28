# =============================================================
# PQC Satellite Communication System
# constants.py — All shared config values
# =============================================================

# ── Node IP addresses (used in GNS3 topology) ──────────────
SAT_NODE_IP       = "192.168.10.10"
GND_STATION_IP    = "192.168.10.20"
MCC_IP            = "192.168.10.30"
KEY_SERVER_IP     = "192.168.10.40"
DNS_SERVER_IP     = "192.168.10.50"
ATTACKER_IP       = "192.168.10.99"

# ── Ports ───────────────────────────────────────────────────
TC_PORT           = 5000    # Telecommand channel
TM_PORT           = 5001    # Telemetry channel
KEY_SERVER_PORT   = 6000    # Key distribution server
DNS_PORT          = 5353    # Internal DNS server
DOH_PORT          = 8053    # DNS-over-HTTPS proxy

# ── PQC Algorithm names (liboqs 0.16.0 FIPS names) ─────────
KEM_ALGORITHM     = "ML-KEM-1024"     # FIPS 203 (was Kyber1024)
SIG_ALGORITHM     = "ML-DSA-65"       # FIPS 204 (was Dilithium3)

# ── Symmetric crypto ────────────────────────────────────────
AES_KEY_SIZE      = 32      # 256 bits
AES_NONCE_SIZE    = 12      # 96 bits (GCM standard)
AES_TAG_SIZE      = 16      # 128-bit auth tag
HMAC_KEY_SIZE     = 32      # 256 bits
HKDF_INFO         = b"pqc-satellite-tc-session-v1"

# ── TC Packet structure ─────────────────────────────────────
TC_VERSION        = 0x01
TC_PACKET_TYPE    = 0x01    # 0x01 = TC, 0x02 = TM

# Command IDs
CMD_STATUS_REQUEST  = 0x01
CMD_MODE_CHANGE     = 0x02
CMD_TELEMETRY_REQ   = 0x03
CMD_ANTENNA_POINT   = 0x04
CMD_POWER_ADJUST    = 0x05
CMD_EMERGENCY_STOP  = 0x0F

CMD_NAMES = {
    0x01: "STATUS_REQUEST",
    0x02: "MODE_CHANGE",
    0x03: "TELEMETRY_REQUEST",
    0x04: "ANTENNA_POINT",
    0x05: "POWER_ADJUST",
    0x0F: "EMERGENCY_STOP"
}

# ── Session ─────────────────────────────────────────────────
SESSION_EXPIRY_SEC  = 3600  # Re-key every hour
MAX_REPLAY_WINDOW   = 100   # Reject if seq is this far behind

# ── Key file paths ───────────────────────────────────────────
KEYS_DIR = "keys"
