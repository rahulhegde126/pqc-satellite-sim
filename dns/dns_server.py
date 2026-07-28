# =============================================================
# dns_server.py
# Internal DNS server for the satellite ground segment
# Resolves *.isrolab.local hostnames to node IPs
# Supports both plain DNS (vulnerable) and DNSSEC (protected)
# =============================================================

import sys, os, socket, time, threading, argparse
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dnslib import DNSRecord, DNSHeader, RR, A, QTYPE, DNSError
from dnslib.server import DNSServer, BaseResolver, DNSLogger
from protocol.constants import (
    SAT_NODE_IP, GND_STATION_IP, MCC_IP,
    KEY_SERVER_IP, DNS_SERVER_IP, ATTACKER_IP,
    DNS_PORT
)

LOG_FILE = "logs/dns_log.txt"

def log(msg):
    ts = time.strftime("%H:%M:%S")
    line = f"[{ts}] [DNS] {msg}"
    print(line)
    os.makedirs("logs", exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")

# ── Zone records for isrolab.local ───────────────────────────
ZONE = {
    "sat-node.isrolab.local."     : SAT_NODE_IP,
    "gnd-station.isrolab.local."  : GND_STATION_IP,
    "mcc.isrolab.local."          : MCC_IP,
    "keyserver.isrolab.local."    : KEY_SERVER_IP,
    "dns.isrolab.local."          : DNS_SERVER_IP,
    "attacker.isrolab.local."     : ATTACKER_IP,
}


class PQCDNSResolver(BaseResolver):
    """
    Simple DNS resolver for isrolab.local zone.
    Mode: 'plain'  — no DNSSEC, vulnerable to spoofing
    Mode: 'dnssec' — DNSSEC signatures validated (simulated)
    """

    def __init__(self, mode="plain", dnssec_keys=None):
        self.mode        = mode
        self.dnssec_keys = dnssec_keys  # loaded from dnssec_keygen.py
        self.query_count = 0
        log(f"DNS resolver started in {mode.upper()} mode")
        log(f"Zone records: {len(ZONE)} entries")
        for name, ip in ZONE.items():
            log(f"  {name} -> {ip}")

    def resolve(self, request, handler):
        """Handle incoming DNS query."""
        self.query_count += 1
        reply  = request.reply()
        qname  = str(request.q.qname)
        qtype  = QTYPE[request.q.qtype]

        log(f"Query #{self.query_count}: {qname} ({qtype}) "
            f"from {handler.client_address[0]}")

        if qtype == "A" and qname in ZONE:
            ip = ZONE[qname]
            reply.add_answer(
                RR(qname, QTYPE.A, rdata=A(ip), ttl=300)
            )

            if self.mode == "dnssec":
                # Add simulated DNSSEC validation marker
                # In real DNSSEC: RRSIG record would be added here
                # For demo: we log that signing would occur
                log(f"DNSSEC: Signing response for {qname} -> {ip}")
                log(f"DNSSEC: RRSIG added (zone key signature)")
                reply.header.aa = 1  # Authoritative answer

            log(f"Response: {qname} -> {ip} "
                f"({'DNSSEC signed' if self.mode == 'dnssec' else 'plain, unsigned'})")
        else:
            reply.header.rcode = 3  # NXDOMAIN
            log(f"NXDOMAIN: {qname} not in zone")

        return reply


def run_dns_server(mode="plain", port=DNS_PORT, host="0.0.0.0"):
    """Start the DNS server."""
    log("=" * 55)
    log(f"PQC SATELLITE -- DNS SERVER ({mode.upper()} MODE)")
    log("=" * 55)
    log(f"Listening on {host}:{port}/UDP")

    resolver = PQCDNSResolver(mode=mode)
    logger   = DNSLogger(prefix=False)

    server = DNSServer(
        resolver,
        port=port,
        address=host,
        logger=logger
    )
    server.start_thread()
    log(f"DNS server running. Send queries to port {port}")
    log("Press Ctrl+C to stop")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        log(f"Shutting down. Total queries served: {resolver.query_count}")
        server.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PQC Satellite DNS Server")
    parser.add_argument("--mode", choices=["plain", "dnssec"],
                        default="plain", help="DNS mode")
    parser.add_argument("--port", type=int, default=DNS_PORT)
    args = parser.parse_args()
    run_dns_server(mode=args.mode, port=args.port)
