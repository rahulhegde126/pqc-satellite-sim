# =============================================================
# live_capture.py
# Takes all 5 Wireshark captures automatically
# Runs the demo and captures simultaneously
# =============================================================

import sys, os, time, subprocess, threading, signal
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CAPTURE_DIR = os.path.dirname(os.path.abspath(__file__))
INTERFACE   = "lo"  # loopback for local testing

def start_capture(filename, duration=20, port_filter=None):
    """Start tshark capture in background."""
    filepath = os.path.join(CAPTURE_DIR, filename)
    cmd = ["sudo", "tshark", "-i", INTERFACE,
           "-a", f"duration:{duration}",
           "-w", filepath]
    if port_filter:
        cmd += ["-f", port_filter]

    print(f"[CAPTURE] Starting: {filename} ({duration}s)")
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )
    return proc, filepath


def take_all_captures():
    """Take all 5 captures with live traffic."""
    print("=" * 60)
    print("WIRESHARK CAPTURE SESSION")
    print("=" * 60)
    print(f"Interface : {INTERFACE}")
    print(f"Output    : {CAPTURE_DIR}/")
    print()

    captures = [
        ("capture_1_all_traffic.pcap",    25, None),
        ("capture_2_tc_channel.pcap",     25, "tcp port 5000"),
        ("capture_3_key_server.pcap",     25, "tcp port 6000"),
        ("capture_4_dns_traffic.pcap",    25, "udp port 5353"),
    ]

    procs = []
    for fname, duration, filt in captures:
        proc, path = start_capture(fname, duration, filt)
        procs.append((proc, path, fname))
        time.sleep(0.3)

    print("\n[CAPTURE] All captures running for 25 seconds...")
    print("[CAPTURE] Starting demo traffic now...\n")

    # Run the demo traffic while capturing
    time.sleep(2)
    os.system("cd ~/pqc-satellite && python3 attacks/attacker.py --attack all 2>/dev/null")

    # Wait for captures to finish
    print("\n[CAPTURE] Waiting for captures to complete...")
    for proc, path, fname in procs:
        proc.wait()
        if os.path.exists(path):
            size = os.path.getsize(path)
            print(f"[CAPTURE] {fname}: {size} bytes")
        else:
            print(f"[CAPTURE] {fname}: NOT CREATED (check sudo permissions)")

    print("\n" + "=" * 60)
    print("CAPTURES COMPLETE")
    print("=" * 60)
    print(f"Files saved in: {CAPTURE_DIR}/")
    print()
    print("Open in Wireshark:")
    for _, path, fname in procs:
        print(f"  wireshark {path}")
    print()
    print("Key display filters in Wireshark:")
    print("  tcp.port == 5000   → TC/TM encrypted traffic")
    print("  tcp.port == 6000   → Key server (Kyber key exchange)")
    print("  frame.len > 3000   → Large PQC packets")
    print("  tcp.stream eq 0    → Follow first TCP stream")


if __name__ == "__main__":
    take_all_captures()
