#!/bin/bash
# =============================================================
# capture_setup.sh
# Sets up all 5 Wireshark captures for the project
# Run this AFTER all nodes are running in GNS3
# =============================================================

CAPTURE_DIR="$(dirname "$0")"
INTERFACE="lo"   # loopback for local testing
                 # Change to "any" or GNS3 bridge interface in GNS3 mode

echo "============================================="
echo "PQC SATELLITE — WIRESHARK CAPTURE SETUP"
echo "============================================="
echo "Interface : $INTERFACE"
echo "Output dir: $CAPTURE_DIR"
echo ""

# Capture 1 — Plaintext TC traffic (run WITHOUT encryption for contrast)
echo "[1] Capture 1: Plain TC traffic (no PQC) — 30 seconds"
echo "    Filter: tcp.port == 5000"
echo "    File  : capture_1_plaintext.pcap"
echo "    Run   : sudo tshark -i $INTERFACE -f 'tcp port 5000' \\"
echo "            -w $CAPTURE_DIR/capture_1_plaintext.pcap &"
echo ""

# Capture 2 — PQC encrypted traffic
echo "[2] Capture 2: PQC encrypted TC traffic — 30 seconds"
echo "    Filter: tcp.port == 5000"
echo "    File  : capture_2_pqc_encrypted.pcap"
echo "    Run   : sudo tshark -i $INTERFACE -f 'tcp port 5000' \\"
echo "            -w $CAPTURE_DIR/capture_2_pqc_encrypted.pcap &"
echo ""

# Capture 3 — Kyber handshake
echo "[3] Capture 3: Kyber key exchange handshake"
echo "    Filter: tcp.port == 5000"
echo "    File  : capture_3_kyber_handshake.pcap"
echo ""

# Capture 4 — DNS plain vs DNSSEC
echo "[4] Capture 4: DNS attack demonstration"
echo "    Filter: udp.port == 5353"
echo "    File  : capture_4_dns_attack.pcap"
echo "    Run   : sudo tshark -i $INTERFACE -f 'udp port 5353' \\"
echo "            -w $CAPTURE_DIR/capture_4_dns_attack.pcap &"
echo ""

# Capture 5 — Replay attack
echo "[5] Capture 5: Replay attack traffic"
echo "    Filter: tcp.port == 5000"
echo "    File  : capture_5_replay_attack.pcap"
echo ""

echo "============================================="
echo "QUICK CAPTURE COMMANDS (copy-paste ready)"
echo "============================================="
echo ""
echo "# Capture ALL traffic on loopback (recommended):"
echo "sudo tshark -i $INTERFACE -w $CAPTURE_DIR/capture_all.pcap"
echo ""
echo "# Open in Wireshark after capture:"
echo "wireshark $CAPTURE_DIR/capture_all.pcap"
echo ""
echo "# Key Wireshark display filters to use:"
echo "  tcp.port == 5000          # TC/TM traffic"
echo "  udp.port == 5353          # DNS traffic"
echo "  tcp.port == 6000          # Key server traffic"
echo "  frame.len > 3000          # Large PQC packets (Kyber+Dilithium)"
echo "  tcp.port == 5000 && tcp.flags.syn == 1  # New connections"
