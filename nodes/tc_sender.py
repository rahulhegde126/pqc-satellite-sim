# =============================================================
# tc_sender.py
# Runs on SAT-NODE (192.168.10.10)
# Sends PQC-encrypted TC commands to MCC via GND-STATION
# Full pipeline: build -> HMAC -> sign -> encrypt -> send
# =============================================================

import sys, os, socket, time, argparse
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto.pqc_kyber     import KyberKEM
from crypto.pqc_dilithium import DilithiumSig
from crypto.pqc_aes       import AESCipher
from crypto.pqc_hmac      import PacketHMAC
from protocol.tc_packet   import TCPacket, TMPacket
from protocol.constants   import (
    TC_PORT, KEYS_DIR, CMD_NAMES,
    CMD_STATUS_REQUEST, CMD_MODE_CHANGE,
    CMD_TELEMETRY_REQ, CMD_EMERGENCY_STOP
)

LOG_FILE = "logs/sat_log.txt"

def log(msg):
    ts = time.strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line)
    os.makedirs("logs", exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")


class SatNode:
    def __init__(self, target_host="127.0.0.1", target_port=TC_PORT):
        self.target_host  = target_host
        self.target_port  = target_port
        self.session_key  = None
        self.hmac_handler = None
        self.sat_sk       = None   # Dilithium signing key
        self.protected_len = None  # stored after first HMAC build
        self.seq_count    = 0
        self.conn         = None

    def load_keys(self):
        """Load SAT-NODE's Dilithium signing key + MCC's Kyber public key."""
        log("[SAT] Loading keys...")
        self.sat_sk    = DilithiumSig.load_signing_key("sat_node", KEYS_DIR)
        self.mcc_pk    = KyberKEM.load_public_key("mcc", KEYS_DIR)
        log(f"[SAT] Dilithium SK loaded : {len(self.sat_sk)} bytes")
        log(f"[SAT] MCC Kyber PK loaded : {len(self.mcc_pk)} bytes")

    def connect(self):
        """Connect to GND-STATION (or MCC directly in test mode)."""
        log(f"[SAT] Connecting to {self.target_host}:{self.target_port}...")
        self.conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.conn.connect((self.target_host, self.target_port))
        log(f"[SAT] Connected.")

    def do_handshake(self):
        """
        Perform Kyber key exchange with MCC.
        Send: ciphertext + protected_len hint
        Receive: HANDSHAKE_OK
        """
        log("[SAT] Starting ML-KEM-1024 handshake...")

        # Encapsulate using MCC's Kyber public key
        kyber_ct, shared_secret = KyberKEM.encapsulate(self.mcc_pk)

        # Derive session keys
        self.session_key = AESCipher.derive_session_key(shared_secret)
        hmac_key         = PacketHMAC.derive_key(self.session_key)
        self.hmac_handler = PacketHMAC(hmac_key)

        # Calculate protected_len by doing a dummy HMAC build
        dummy_tc = TCPacket(seq_count=0, command_id=CMD_STATUS_REQUEST).build()
        dummy_protected = self.hmac_handler.build_protected_packet(dummy_tc, seq_count=0)
        # Reset HMAC state (seq counter)
        self.hmac_handler = PacketHMAC(hmac_key)

        # But we need real protected_len — it depends on tc data length
        # Send a sentinel value; MCC will learn it from first real packet
        # Actually: protected = tc_raw + seq(4) + ts(8) + hmac(32) = len(tc_raw) + 44
        # tc_raw minimum = 18 bytes (TCPacket with no payload)
        # We send 0 as hint; MCC will use bundle structure to figure it out
        # Better: send actual dummy protected_len
        self.protected_len = len(dummy_protected)

        # Wire format: [4-byte ct_len][kyber_ct][4-byte protected_len]
        msg = (
            len(kyber_ct).to_bytes(4, 'big') +
            kyber_ct +
            self.protected_len.to_bytes(4, 'big')
        )
        self.conn.send(msg)

        # Wait for ACK
        ack = self.conn.recv(12)
        if ack != b"HANDSHAKE_OK":
            raise RuntimeError(f"Handshake failed, got: {ack}")

        log(f"[SAT] Handshake OK. Session key: {self.session_key.hex()[:24]}...")
        log(f"[SAT] Protected len hint: {self.protected_len}")

    def send_tc_command(self, command_id: int, payload: bytes = b""):
        """
        Build, protect, sign, encrypt and send one TC packet.
        Receive and verify TM response.
        """
        self.seq_count += 1
        seq = self.seq_count

        # Step 1: Build TC packet
        tc_pkt = TCPacket(
            seq_count  = seq,
            command_id = command_id,
            payload    = payload
        )
        tc_raw = tc_pkt.build()

        # Step 2: HMAC protect
        protected = self.hmac_handler.build_protected_packet(tc_raw, seq_count=seq)
        actual_protected_len = len(protected)

        # Step 3: Dilithium sign
        signature = DilithiumSig.sign(self.sat_sk, protected)

        # Step 4: Bundle = sig_len(4) | protected_len(4) | protected | signature
        bundle = (len(signature).to_bytes(4, 'big') +
                  actual_protected_len.to_bytes(4, 'big') +
                  protected + signature)

        # Step 5: AES-256-GCM encrypt
        aad = seq.to_bytes(4, 'big')
        encrypted = AESCipher.encrypt(self.session_key, bundle, aad)

        # Step 6: Send with length prefix
        self.conn.send(len(encrypted).to_bytes(4, 'big') + encrypted)

        cmd_name = CMD_NAMES.get(command_id, hex(command_id))
        log(f"[SAT] SENT seq={seq} cmd={cmd_name} "
            f"tc={len(tc_raw)}B protected={len(protected)}B "
            f"sig={len(signature)}B on_wire={len(encrypted)}B")

        # Step 7: Receive TM response
        hdr = self.conn.recv(4)
        if not hdr or len(hdr) < 4:
            log(f"[SAT] No TM response for seq={seq}")
            return False

        tm_len = int.from_bytes(hdr, 'big')
        tm_raw = b""
        while len(tm_raw) < tm_len:
            chunk = self.conn.recv(tm_len - len(tm_raw))
            if not chunk: break
            tm_raw += chunk

        try:
            tm = TMPacket.parse(tm_raw)
            status = TMPacket.STATUS_NAMES.get(tm.status, "UNKNOWN")
            log(f"[SAT] TM response seq={tm.tc_seq} "
                f"status={status} msg={tm.message.decode()[:40]}")
            return tm.status == TMPacket.STATUS_OK
        except Exception as e:
            log(f"[SAT] TM parse error: {e}")
            return False

    def run_demo(self, count=5, interval=1.0):
        """Send a sequence of TC commands as a demo."""
        commands = [
            (CMD_STATUS_REQUEST,  b""),
            (CMD_MODE_CHANGE,     b"\x02"),
            (CMD_TELEMETRY_REQ,   b"\x01\x00"),
            (CMD_STATUS_REQUEST,  b""),
            (CMD_EMERGENCY_STOP,  b"\xFF"),
        ]
        log(f"[SAT] Starting demo: {count} TC packets, interval={interval}s")
        for i in range(count):
            cmd_id, payload = commands[i % len(commands)]
            success = self.send_tc_command(cmd_id, payload)
            if not success:
                log(f"[SAT] WARNING: packet {i+1} was rejected by MCC")
            time.sleep(interval)
        log(f"[SAT] Demo complete. Sent {self.seq_count} packets.")

    def close(self):
        if self.conn:
            self.conn.send(b'\x00\x00\x00\x00')
            self.conn.close()
            log("[SAT] Connection closed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SAT-NODE TC Sender")
    parser.add_argument("--host",     default="127.0.0.1", help="GND-STATION IP")
    parser.add_argument("--port",     default=TC_PORT, type=int)
    parser.add_argument("--count",    default=5, type=int, help="Number of TC packets")
    parser.add_argument("--interval", default=1.0, type=float, help="Seconds between packets")
    args = parser.parse_args()

    sat = SatNode(target_host=args.host, target_port=args.port)
    sat.load_keys()
    sat.connect()
    sat.do_handshake()
    sat.run_demo(count=args.count, interval=args.interval)
    sat.close()
