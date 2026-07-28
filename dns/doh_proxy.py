# =============================================================
# doh_proxy.py
# DNS-over-HTTPS proxy demonstration
# Shows how plain DNS leaks hostnames vs DoH hides them
# Wireshark: plain DNS shows every hostname in cleartext
#            DoH shows only encrypted HTTPS traffic
# =============================================================

import sys, os, socket, time, json, base64, threading
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from protocol.constants import DNS_PORT, DOH_PORT

LOG_FILE = "logs/doh_log.txt"

def log(msg):
    ts = time.strftime("%H:%M:%S")
    line = f"[{ts}] [DoH] {msg}"
    print(line)
    os.makedirs("logs", exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")


def demo_dns_leakage():
    """
    Demonstrate what Wireshark sees with plain DNS vs DoH.
    Shows why DNS privacy matters for satellite ground segments.
    """
    print("=" * 60)
    print("DNS LEAKAGE DEMO — Plain DNS vs DNS-over-HTTPS")
    print("=" * 60)

    print("\n[SCENARIO] Ground station resolves internal hostnames")
    print("           An attacker passively watches the network")
    print()

    # What Wireshark sees with plain DNS
    print("--- WITH PLAIN DNS (udp port 53) ---")
    print("Wireshark capture shows:")
    queries = [
        ("mcc.isrolab.local",       MCC_IP := "192.168.10.30"),
        ("keyserver.isrolab.local", KS_IP  := "192.168.10.40"),
        ("gnd-station.isrolab.local","192.168.10.20"),
    ]
    for name, ip in queries:
        print(f"  DNS Query : {name}")
        print(f"  DNS Reply : {name} -> {ip}")
        print(f"  [EXPOSED] Attacker now knows: '{name}' is at {ip}")
        print()

    print("Attacker has mapped the ENTIRE internal network topology!")
    print("Without sending a single packet to any server.")
    print()

    # What Wireshark sees with DoH
    print("--- WITH DNS-over-HTTPS (tcp port 443) ---")
    print("Wireshark capture shows:")
    print("  TLS handshake (encrypted)")
    print("  HTTPS POST /dns-query (encrypted)")
    print("  HTTPS 200 OK (encrypted)")
    print("  [PROTECTED] Attacker sees: 'some HTTPS traffic'")
    print("  [PROTECTED] Cannot determine which hostnames are being resolved")
    print()
    print("Internal network topology completely hidden from passive observer")

    print("\n" + "=" * 60)
    print("DoH SECURITY BENEFIT FOR SATELLITE GROUND SEGMENT")
    print("=" * 60)
    print("Plain DNS : leaks every internal hostname + IP mapping")
    print("DoH       : hides DNS queries inside HTTPS encryption")
    print("Combined with DNSSEC: queries hidden AND responses verified")


def simulate_doh_query(hostname: str):
    """
    Simulate what a DoH query looks like vs plain DNS.
    """
    print(f"\n[DoH] Resolving: {hostname}")

    # Plain DNS wire format (simplified)
    plain_query = (
        b"\x00\x01"  # Transaction ID
        b"\x01\x00"  # Standard query
        b"\x00\x01"  # 1 question
        b"\x00\x00\x00\x00\x00\x00"
    ) + hostname.encode()
    print(f"Plain DNS packet (visible to Wireshark): {plain_query.hex()}")
    print(f"Contains hostname: '{hostname}' — fully readable!")

    # DoH representation (what goes inside HTTPS)
    doh_payload = base64.urlsafe_b64encode(plain_query).decode()
    print(f"\nDoH query (inside HTTPS, encrypted on wire):")
    print(f"POST /dns-query HTTP/2")
    print(f"Content-Type: application/dns-message")
    print(f"Body (base64): {doh_payload[:40]}...")
    print(f"On wire: ENCRYPTED — Wireshark shows only TLS traffic")


if __name__ == "__main__":
    demo_dns_leakage()
    print()
    simulate_doh_query("mcc.isrolab.local")
    simulate_doh_query("keyserver.isrolab.local")
