# =============================================================
# ground_station.py
# Runs on GND-STATION node (192.168.10.20)
# Pure relay — forwards encrypted packets without decrypting
# This is realistic: ground station doesn't need to see TC content
# Also logs all packet sizes for Wireshark correlation
# =============================================================

import sys, os, socket, time, threading
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from protocol.constants import TC_PORT, MCC_IP

LOG_FILE = "logs/gnd_log.txt"

def log(msg):
    ts = time.strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line)
    os.makedirs("logs", exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")


class GroundStation:
    def __init__(self, listen_host="0.0.0.0", listen_port=TC_PORT,
                 mcc_host=None, mcc_port=TC_PORT):
        self.listen_host = listen_host
        self.listen_port = listen_port
        # In local test mode MCC is on localhost different port
        self.mcc_host    = mcc_host or MCC_IP
        self.mcc_port    = mcc_port
        self.stats       = {"forwarded": 0, "bytes_total": 0}

    def relay_session(self, src_conn, src_addr):
        """
        Open connection to MCC and relay everything bidirectionally.
        Does NOT decrypt — just forwards raw bytes.
        """
        log(f"[GND] Incoming from {src_addr} — connecting to MCC "
            f"{self.mcc_host}:{self.mcc_port}")
        try:
            mcc_conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            mcc_conn.connect((self.mcc_host, self.mcc_port))
            log(f"[GND] Connected to MCC. Relaying session...")

            def forward(src, dst, direction):
                """Forward all data from src to dst."""
                try:
                    while True:
                        # Read length prefix
                        hdr = src.recv(4)
                        if not hdr or len(hdr) < 4:
                            break
                        pkt_len = int.from_bytes(hdr, 'big')
                        if pkt_len == 0:
                            dst.send(b'\x00\x00\x00\x00')
                            break

                        # Read full packet
                        data = b""
                        while len(data) < pkt_len:
                            chunk = src.recv(pkt_len - len(data))
                            if not chunk:
                                break
                            data += chunk

                        # Forward with length prefix
                        dst.send(hdr + data)

                        if direction == "SAT->MCC":
                            self.stats["forwarded"] += 1
                            self.stats["bytes_total"] += len(data)
                            log(f"[GND] Forwarded {direction}: "
                                f"{len(data)} bytes (encrypted, opaque)")
                        else:
                            log(f"[GND] Forwarded {direction}: "
                                f"{len(data)} bytes (TM response)")
                except Exception as e:
                    log(f"[GND] Forward error ({direction}): {e}")

            # Special handling: first exchange is handshake (no length prefix on ACK)
            # Forward handshake ciphertext from SAT to MCC
            hs_hdr = src_conn.recv(4)
            ct_len = int.from_bytes(hs_hdr, 'big')
            ct = b""
            while len(ct) < ct_len:
                chunk = src_conn.recv(ct_len - len(ct))
                if not chunk: break
                ct += chunk
            pl_bytes = src_conn.recv(4)
            mcc_conn.send(hs_hdr + ct + pl_bytes)
            log(f"[GND] Relayed handshake: {ct_len} byte Kyber ciphertext")

            # Relay MCC handshake ACK back
            ack = mcc_conn.recv(12)
            src_conn.send(ack)
            log(f"[GND] Relayed handshake ACK: {ack}")

            # Now relay TC packets (SAT->MCC) and TM responses (MCC->SAT)
            t1 = threading.Thread(
                target=forward, args=(src_conn, mcc_conn, "SAT->MCC"), daemon=True
            )
            t2 = threading.Thread(
                target=forward, args=(mcc_conn, src_conn, "MCC->SAT"), daemon=True
            )
            t1.start(); t2.start()
            t1.join();  t2.join()

        except Exception as e:
            log(f"[GND] Session error: {e}")
        finally:
            try: mcc_conn.close()
            except: pass
            src_conn.close()
            log(f"[GND] Session ended. Stats: {self.stats}")

    def start(self):
        log("=" * 55)
        log("PQC SATELLITE -- GROUND STATION (RELAY)")
        log("=" * 55)
        log(f"[GND] Listening on {self.listen_host}:{self.listen_port}")
        log(f"[GND] Forwarding to MCC: {self.mcc_host}:{self.mcc_port}")

        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((self.listen_host, self.listen_port))
        server.listen(5)

        while True:
            conn, addr = server.accept()
            t = threading.Thread(
                target=self.relay_session, args=(conn, addr), daemon=True
            )
            t.start()


if __name__ == "__main__":
    import sys
    mcc_host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    mcc_port = int(sys.argv[2]) if len(sys.argv) > 2 else 5001
    gnd = GroundStation(
        listen_host="0.0.0.0", listen_port=TC_PORT,
        mcc_host=mcc_host, mcc_port=mcc_port
    )
    gnd.start()
