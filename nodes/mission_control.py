# =============================================================
# mission_control.py
# Runs on MCC node (192.168.10.30 in GNS3 / localhost:5000 in test)
# Receives encrypted TC packets, verifies all 4 security layers
# Sends TM (telemetry) responses back
# =============================================================

import sys, os, socket, json, time, threading, requests
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto.pqc_kyber     import KyberKEM
from crypto.pqc_dilithium import DilithiumSig
from crypto.pqc_aes       import AESCipher
from crypto.pqc_hmac      import PacketHMAC
from protocol.tc_packet   import TCPacket, TMPacket
from protocol.constants   import (
    TC_PORT, TM_PORT, KEY_SERVER_PORT, KEYS_DIR,
    CMD_NAMES, MCC_IP
)

LOG_FILE = "logs/mcc_log.txt"


def log(msg):
    ts = time.strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line)
    os.makedirs("logs", exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")


class MissionControl:
    def __init__(self, host="0.0.0.0", port=TC_PORT,
                 key_server_url=None, use_local_keys=True):
        self.host           = host
        self.port           = port
        self.key_server_url = key_server_url
        self.use_local_keys = use_local_keys

        # Crypto state
        self.kyber_pk       = None
        self.kyber_sk       = None
        self.session_key    = None
        self.hmac_handler   = None
        self.sat_dilithium_vk = None
        self.protected_len  = None   # learned from first handshake

        # Stats
        self.stats = {
            "received": 0, "accepted": 0,
            "rejected_crypto": 0, "rejected_replay": 0,
            "rejected_sig": 0
        }

    # ── Key loading ────────────────────────────────────────────
    def load_keys(self):
        """Load MCC's own keys + SAT-NODE's verify key."""
        log("[MCC] Loading keys...")

        if self.use_local_keys:
            # Load from local keys/ directory
            self.kyber_pk = KyberKEM.load_public_key("mcc", KEYS_DIR)
            self.kyber_sk = KyberKEM.load_secret_key("mcc", KEYS_DIR)
            self.sat_dilithium_vk = DilithiumSig.load_verify_key("sat_node", KEYS_DIR)
        else:
            # Fetch from key server
            resp = requests.get(
                f"{self.key_server_url}/keys/mcc", timeout=5
            )
            data = resp.json()
            self.kyber_pk = bytes.fromhex(data["kyber_pk"])
            # For sk we still need local file
            self.kyber_sk = KyberKEM.load_secret_key("mcc", KEYS_DIR)
            resp2 = requests.get(
                f"{self.key_server_url}/keys/sat_node/dilithium", timeout=5
            )
            self.sat_dilithium_vk = bytes.fromhex(
                resp2.json()["dilithium_vk"]
            )

        log(f"[MCC] Kyber PK loaded     : {len(self.kyber_pk)} bytes")
        log(f"[MCC] Kyber SK loaded     : {len(self.kyber_sk)} bytes")
        log(f"[MCC] SAT Dilithium VK    : {len(self.sat_dilithium_vk)} bytes")

    # ── Kyber handshake ────────────────────────────────────────
    def handle_handshake(self, conn, addr):
        """
        Receive Kyber ciphertext from SAT-NODE.
        Decapsulate to get shared secret.
        Derive session key + HMAC key.
        """
        log(f"[MCC] Handshake request from {addr}")

        # Receive handshake packet:
        # [4-byte length][kyber_ciphertext][4-byte protected_len]
        header = conn.recv(4)
        ct_len = int.from_bytes(header, 'big')
        kyber_ct = b""
        while len(kyber_ct) < ct_len:
            chunk = conn.recv(ct_len - len(kyber_ct))
            if not chunk:
                break
            kyber_ct += chunk

        # Receive protected_len (4 bytes) — so MCC knows how to split bundles
        pl_bytes = conn.recv(4)
        self.protected_len = int.from_bytes(pl_bytes, 'big')

        # Decapsulate
        shared_secret = KyberKEM.decapsulate(self.kyber_sk, kyber_ct)
        self.session_key  = AESCipher.derive_session_key(shared_secret)
        hmac_key          = PacketHMAC.derive_key(self.session_key)
        self.hmac_handler = PacketHMAC(hmac_key)

        # Send ACK
        conn.send(b"HANDSHAKE_OK")
        log(f"[MCC] Handshake complete. Session key: "
            f"{self.session_key.hex()[:24]}... "
            f"protected_len={self.protected_len}")

    # ── TC packet handler ──────────────────────────────────────
    def handle_tc_packet(self, data: bytes, seq_hint: int):
        """
        Full 4-layer verification pipeline:
        1. AES-256-GCM decrypt
        2. Split bundle
        3. Dilithium verify
        4. HMAC + replay check
        5. Parse TC packet
        """
        self.stats["received"] += 1
        aad = seq_hint.to_bytes(4, 'big')

        # Layer 1: AES-256-GCM decrypt
        try:
            bundle = AESCipher.decrypt(self.session_key, data, aad)
        except Exception as e:
            self.stats["rejected_crypto"] += 1
            log(f"[MCC] CRYPTO_FAIL seq={seq_hint}: {e}")
            return None, "CRYPTO_FAIL"

        # Layer 2: Split bundle (sig_len=4, protected_len=4, then data)
        sig_size      = int.from_bytes(bundle[0:4], 'big')
        prot_len      = int.from_bytes(bundle[4:8], 'big')
        protected     = bundle[8 : 8 + prot_len]
        signature     = bundle[8 + prot_len :]

        # Layer 3: Dilithium signature verify
        if not DilithiumSig.verify(self.sat_dilithium_vk, protected, signature):
            self.stats["rejected_sig"] += 1
            log(f"[MCC] AUTH_FAIL seq={seq_hint}: Dilithium verification failed")
            return None, "AUTH_FAIL"

        # Layer 4: HMAC + replay detection
        try:
            tc_raw, seq, ts = self.hmac_handler.verify_protected_packet(protected)
        except ValueError as e:
            if "REPLAY" in str(e):
                self.stats["rejected_replay"] += 1
                log(f"[MCC] REPLAY_DETECTED seq={seq_hint}: {e}")
                return None, "REPLAY_DETECTED"
            else:
                self.stats["rejected_crypto"] += 1
                log(f"[MCC] INTEGRITY_FAIL seq={seq_hint}: {e}")
                return None, "INTEGRITY_FAIL"

        # Layer 5: Parse TC packet
        try:
            tc_pkt = TCPacket.parse(tc_raw)
        except ValueError as e:
            log(f"[MCC] PARSE_FAIL seq={seq_hint}: {e}")
            return None, "PARSE_FAIL"

        self.stats["accepted"] += 1
        cmd_name = CMD_NAMES.get(tc_pkt.command_id, hex(tc_pkt.command_id))
        log(f"[MCC] ACCEPTED seq={seq} cmd={cmd_name} "
            f"payload={tc_pkt.payload.hex()}")
        return tc_pkt, "OK"

    # ── Main server loop ───────────────────────────────────────
    def start(self):
        log("=" * 55)
        log("PQC SATELLITE -- MISSION CONTROL (MCC)")
        log("=" * 55)

        self.load_keys()

        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.host, self.port))
        server.listen(5)
        log(f"[MCC] Listening on {self.host}:{self.port}")

        while True:
            conn, addr = server.accept()
            log(f"[MCC] Connection from {addr}")
            thread = threading.Thread(
                target=self.handle_connection,
                args=(conn, addr),
                daemon=True
            )
            thread.start()

    def handle_connection(self, conn, addr):
        """Handle one complete session from a sender node."""
        try:
            # First message is always handshake
            self.handle_handshake(conn, addr)

            seq_hint = 1
            while True:
                # Receive packet length prefix (4 bytes)
                hdr = conn.recv(4)
                if not hdr or len(hdr) < 4:
                    break
                pkt_len = int.from_bytes(hdr, 'big')
                if pkt_len == 0:
                    break

                # Receive full encrypted packet
                data = b""
                while len(data) < pkt_len:
                    chunk = conn.recv(pkt_len - len(data))
                    if not chunk:
                        break
                    data += chunk

                # Verify and decode
                tc_pkt, status = self.handle_tc_packet(data, seq_hint)

                # Send TM response
                if tc_pkt:
                    tm = TMPacket(
                        tc_seq  = tc_pkt.seq_count,
                        status  = TMPacket.STATUS_OK,
                        message = f"CMD {CMD_NAMES.get(tc_pkt.command_id,'?')} ACCEPTED"
                    )
                else:
                    tm = TMPacket(
                        tc_seq  = seq_hint,
                        status  = TMPacket.STATUS_REJECT,
                        message = status
                    )
                tm_raw = tm.build()
                conn.send(len(tm_raw).to_bytes(4, 'big') + tm_raw)
                seq_hint += 1

        except Exception as e:
            log(f"[MCC] Connection error from {addr}: {e}")
        finally:
            conn.close()
            log(f"[MCC] Stats: {self.stats}")


if __name__ == "__main__":
    mcc = MissionControl(use_local_keys=True)
    mcc.start()
