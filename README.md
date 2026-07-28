# Post-Quantum Secure Satellite Communication System

**ISRO Internship Project — Simulation and Demonstration**

## Overview
A post-quantum cryptographic security framework for satellite ground segment communication, simulating the Telecommand (TC) and Telemetry (TM) channel between a satellite node and mission control centre. Built using GNS3, Python, Wireshark, and the Open Quantum Safe library.

## Algorithms Used
- ML-KEM-1024 (FIPS 203) — Post-quantum key exchange, replaces RSA and ECDH
- ML-DSA-65 (FIPS 204) — Post-quantum digital signatures, replaces ECDSA
- AES-256-GCM — Symmetric authenticated encryption, quantum-resistant at 256-bit
- HMAC-SHA3-256 — Per-packet integrity and replay attack detection
- DNSSEC + DNS-over-HTTPS — Secure internal name resolution

## Tools
- GNS3 — 7-node network topology emulation
- Python 3.10 — Full protocol and cryptographic implementation
- Wireshark — Live packet capture and security analysis
- Scapy — Attack demonstration scripts
- liboqs (Open Quantum Safe) — NIST PQC algorithm library (liboqs 0.16.0)

## Network Topology (GNS3)

    SAT-NODE      192.168.10.10  — satellite node, TC sender
    GND-STATION   192.168.10.20  — relay node, blind forwarding
    MCC           192.168.10.30  — mission control, TC receiver and verifier
    KEY-SERVER    192.168.10.40  — PQC key distribution server
    DNS-SERVER    192.168.10.50  — DNSSEC resolver
    ATTACKER      192.168.10.99  — attack demonstration node

## TC Packet Security Pipeline

    SAT-NODE builds TC packet
        → HMAC-SHA3-256 integrity tag added
        → ML-DSA-65 signature appended
        → AES-256-GCM encryption applied
        → UDP packet sent to GND-STATION

    GND-STATION relays encrypted packet to MCC (cannot read content)

    MCC receives encrypted packet
        → AES-256-GCM decryption and auth tag verification
        → HMAC verification and sequence counter replay check
        → ML-DSA-65 signature verification
        → TC command accepted or rejected with reason code

## Attack Demonstrations

    Attack 1 — DNS Cache Poisoning
    Method   : Scapy intercepts DNS query, races spoofed response with fake IP
    Defeated : DNSSEC signature verification rejects forged response

    Attack 2 — TC Packet Replay
    Method   : Attacker captures valid encrypted packet, retransmits 10s later
    Defeated : HMAC sequence counter detects stale seq, REPLAY_DETECTED logged

    Attack 3 — MITM Ciphertext Bit-flip
    Method   : Attacker flips one bit in ciphertext body during transit
    Defeated : AES-256-GCM authentication tag fails, packet rejected immediately

## Project Structure

    pqc-satellite/
    crypto/
        pqc_kyber.py       ML-KEM-1024 key encapsulation wrapper
        pqc_dilithium.py   ML-DSA-65 digital signature wrapper
        pqc_aes.py         AES-256-GCM authenticated encryption wrapper
        pqc_hmac.py        HMAC-SHA3-256 integrity and replay protection
        test_crypto.py     Full pipeline integration tests
    protocol/
        tc_packet.py       CCSDS-inspired TC/TM binary packet builder
        constants.py       Node IPs, ports, algorithm names, command IDs
    nodes/
        key_server.py      Flask server distributing PQC public keys
        mission_control.py MCC — 4-layer TC verification pipeline
        ground_station.py  Relay node — blind encrypted forwarding
        tc_sender.py       SAT-NODE — full PQC encryption pipeline
    dns/
        dns_server.py      Internal DNS with DNSSEC mode
        dnssec_keygen.py   Zone signing and verification demo
        doh_proxy.py       DNS-over-HTTPS leakage demonstration
    attacks/
        attacker.py        DNS spoof, replay, and MITM attack scripts

## Installation

    git clone https://github.com/rahulhegde126/pqc-satellite-sim.git
    cd pqc-satellite-sim

    Install liboqs:
    git clone https://github.com/open-quantum-safe/liboqs.git
    cd liboqs && mkdir build && cd build
    cmake -GNinja -DOQS_DIST_BUILD=ON -DBUILD_SHARED_LIBS=ON -DOQS_ALGS_ENABLED=All ..
    ninja && sudo ninja install && sudo ldconfig
    cd ../..

    Install Python dependencies:
    pip3 install oqs-python cryptography scapy dnslib flask requests

    Run crypto tests:
    python3 crypto/test_crypto.py

## Running the Demo

    Terminal 1 — Key Server:
    python3 nodes/key_server.py

    Terminal 2 — Mission Control:
    python3 nodes/mission_control.py

    Terminal 3 — Ground Station:
    python3 nodes/ground_station.py 127.0.0.1 5000

    Terminal 4 — SAT-NODE:
    python3 nodes/tc_sender.py --host 127.0.0.1 --port 5000 --count 5 --interval 1

    Terminal 5 — Attack Demo:
    python3 attacks/attacker.py --attack all

## Results

    TC packets transmitted  : 5
    TC packets accepted     : 5
    Rejected (crypto fail)  : 0
    Rejected (replay)       : 0
    Rejected (bad sig)      : 0
    Attacks launched        : 3
    Attacks defeated        : 3
    On-wire packet size     : approximately 3400 bytes per TC packet
    PQC latency overhead    : less than 2ms per packet

## Author
Rahul N Hegde
B.Tech ECE, PES University Bengaluru
ISRO Def-Space Internship 2026
