# =============================================================
# dnssec_keygen.py
# Simulates DNSSEC zone signing using HMAC-SHA256
# In production: would use RSA or ECDSA zone keys
# For demo: shows concept of signing DNS records
# and how tampering with response is detected
# =============================================================

import sys, os, hmac, hashlib, json, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from protocol.constants import (
    SAT_NODE_IP, GND_STATION_IP, MCC_IP,
    KEY_SERVER_IP, DNS_SERVER_IP
)

ZONE_KEY_FILE  = "keys/dns_zone_key.bin"
ZONE_SIGN_FILE = "keys/dns_zone_signatures.json"

ZONE = {
    "sat-node.isrolab.local"    : SAT_NODE_IP,
    "gnd-station.isrolab.local" : GND_STATION_IP,
    "mcc.isrolab.local"         : MCC_IP,
    "keyserver.isrolab.local"   : KEY_SERVER_IP,
    "dns.isrolab.local"         : DNS_SERVER_IP,
}


def generate_zone_key():
    """Generate a random zone signing key."""
    os.makedirs("keys", exist_ok=True)
    zone_key = os.urandom(32)
    with open(ZONE_KEY_FILE, "wb") as f:
        f.write(zone_key)
    print(f"[DNSSEC] Zone key generated: {ZONE_KEY_FILE}")
    print(f"[DNSSEC] Key (hex): {zone_key.hex()[:32]}...")
    return zone_key


def load_zone_key():
    """Load existing zone key."""
    with open(ZONE_KEY_FILE, "rb") as f:
        return f.read()


def sign_zone(zone_key: bytes):
    """
    Sign all DNS records in the zone.
    Each record gets an RRSIG = HMAC-SHA256(zone_key, name+ip+ttl)
    """
    signatures = {}
    ttl = 300

    for name, ip in ZONE.items():
        # Build the record data to sign
        record_data = f"{name}:A:{ip}:TTL={ttl}".encode()
        rrsig = hmac.new(zone_key, record_data, hashlib.sha256).hexdigest()
        signatures[name] = {
            "ip"    : ip,
            "ttl"   : ttl,
            "rrsig" : rrsig,
            "signed": int(time.time())
        }
        print(f"[DNSSEC] Signed: {name} -> {ip}")
        print(f"         RRSIG: {rrsig[:32]}...")

    with open(ZONE_SIGN_FILE, "w") as f:
        json.dump(signatures, f, indent=2)
    print(f"\n[DNSSEC] Zone signatures saved: {ZONE_SIGN_FILE}")
    return signatures


def verify_dns_response(name: str, ip: str, rrsig: str, zone_key: bytes):
    """
    Verify a DNS response's RRSIG.
    Returns True if signature is valid, False if spoofed/tampered.
    """
    ttl = 300
    record_data = f"{name}:A:{ip}:TTL={ttl}".encode()
    expected_rrsig = hmac.new(zone_key, record_data, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected_rrsig, rrsig)


def demo_dnssec():
    """
    Full DNSSEC demo:
    1. Generate zone key
    2. Sign all records
    3. Show legitimate query verification
    4. Show spoofed response detection
    """
    print("=" * 55)
    print("DNSSEC ZONE SIGNING DEMO")
    print("=" * 55)

    # Generate and sign
    zone_key   = generate_zone_key()
    signatures = sign_zone(zone_key)

    print("\n--- Legitimate DNS response verification ---")
    name = "mcc.isrolab.local"
    ip   = signatures[name]["ip"]
    rrsig = signatures[name]["rrsig"]

    result = verify_dns_response(name, ip, rrsig, zone_key)
    print(f"Query : {name}")
    print(f"IP    : {ip}")
    print(f"RRSIG : {rrsig[:32]}...")
    print(f"Verify: {'PASS — legitimate response' if result else 'FAIL'}")

    print("\n--- Attacker spoofed response (fake IP) ---")
    fake_ip    = "192.168.10.99"
    fake_rrsig = "deadbeef" * 8  # Attacker can't forge real RRSIG

    result2 = verify_dns_response(name, fake_ip, fake_rrsig, zone_key)
    print(f"Query : {name}")
    print(f"IP    : {fake_ip}  <-- ATTACKER'S IP")
    print(f"RRSIG : {fake_rrsig[:32]}...  <-- FORGED")
    print(f"Verify: {'PASS' if result2 else 'FAIL — DNSSEC detected spoof!'}")

    print("\n--- Attacker uses real RRSIG but changes IP ---")
    result3 = verify_dns_response(name, fake_ip, rrsig, zone_key)
    print(f"Query : {name}")
    print(f"IP    : {fake_ip}  <-- CHANGED")
    print(f"RRSIG : {rrsig[:32]}...  <-- REAL (stolen)")
    print(f"Verify: {'PASS' if result3 else 'FAIL — IP mismatch detected!'}")

    print("\n" + "=" * 55)
    print("DNSSEC SUMMARY")
    print("=" * 55)
    print("Legitimate response  : VERIFIED")
    print("Spoofed IP + fake sig: REJECTED")
    print("Spoofed IP + real sig: REJECTED (sig covers the IP)")
    print("Attacker cannot win without the zone private key")


if __name__ == "__main__":
    demo_dnssec()
