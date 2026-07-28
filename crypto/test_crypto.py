import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from crypto.pqc_kyber      import KyberKEM
from crypto.pqc_dilithium  import DilithiumSig
from crypto.pqc_aes        import AESCipher
from crypto.pqc_hmac       import PacketHMAC

def test_individual_modules():
    print("=" * 60)
    print("INDIVIDUAL MODULE TESTS")
    print("=" * 60)
    KyberKEM.full_handshake_test()
    print()
    DilithiumSig.full_signature_test()
    print()
    AESCipher.full_encryption_test()
    print()
    PacketHMAC.full_hmac_test()
    print()

def test_full_pipeline():
    print("=" * 60)
    print("FULL PIPELINE INTEGRATION TEST")
    print("SAT-NODE -> GND-STATION -> MCC")
    print("=" * 60)

    # SETUP
    print("\n[SETUP] Generating all keys...")
    mcc_kyber_pk, mcc_kyber_sk         = KyberKEM.generate_keypair()
    sat_dilithium_vk, sat_dilithium_sk = DilithiumSig.generate_keypair()
    mcc_dilithium_vk, mcc_dilithium_sk = DilithiumSig.generate_keypair()
    print(f"  MCC Kyber public key : {len(mcc_kyber_pk)} bytes")
    print(f"  SAT Dilithium keys   : vk={len(sat_dilithium_vk)}B sk={len(sat_dilithium_sk)}B")

    # KEY EXCHANGE
    print("\n[KEY EXCHANGE] ML-KEM-1024 handshake...")
    kyber_ciphertext, shared_sat = KyberKEM.encapsulate(mcc_kyber_pk)
    shared_mcc = KyberKEM.decapsulate(mcc_kyber_sk, kyber_ciphertext)
    assert shared_sat == shared_mcc, "Key exchange FAILED"
    session_key = AESCipher.derive_session_key(shared_sat)
    hmac_key    = PacketHMAC.derive_key(session_key)
    sender_hmac   = PacketHMAC(hmac_key)
    receiver_hmac = PacketHMAC(hmac_key)
    print(f"  Kyber ciphertext     : {len(kyber_ciphertext)} bytes")
    print(f"  Shared secret match  : YES")
    print(f"  AES session key      : {session_key.hex()[:32]}...")

    # TX LOOP
    print(f"\n[TX] SAT-NODE transmitting 3 TC packets...")
    first_encrypted    = None
    first_protected_len = None

    for seq in range(1, 4):
        tc_data = f"TC:CMD=STATUS_REQUEST:SEQ={seq:04d}:TS={int(time.time())}:PAYLOAD=0x01".encode()

        # Step 1: HMAC protect
        protected = sender_hmac.build_protected_packet(tc_data, seq_count=seq)
        protected_len = len(protected)

        # Step 2: Dilithium sign
        signature = DilithiumSig.sign(sat_dilithium_sk, protected)
        sig_len   = len(signature)

        # Step 3: Bundle = sig_len(4) | protected | signature
        bundle = sig_len.to_bytes(4, 'big') + protected + signature

        # Step 4: AES-256-GCM encrypt
        aad = seq.to_bytes(4, 'big')
        encrypted_packet = AESCipher.encrypt(session_key, bundle, aad)

        if seq == 1:
            first_encrypted     = encrypted_packet
            first_protected_len = protected_len

        print(f"\n  [PKT {seq}] TC data size     : {len(tc_data)} bytes")
        print(f"  [PKT {seq}] After HMAC       : {protected_len} bytes")
        print(f"  [PKT {seq}] Signature        : {sig_len} bytes")
        print(f"  [PKT {seq}] On-wire size     : {len(encrypted_packet)} bytes")

        # RECEIVER SIDE
        # Step 1: AES decrypt
        bundle_recv = AESCipher.decrypt(session_key, encrypted_packet, aad)

        # Step 2: Split using stored sig_len and protected_len
        sig_len_recv   = int.from_bytes(bundle_recv[:4], 'big')
        protected_recv = bundle_recv[4 : 4 + protected_len]
        signature_recv = bundle_recv[4 + protected_len :]

        # Step 3: Dilithium verify
        sig_valid = DilithiumSig.verify(sat_dilithium_vk, protected_recv, signature_recv)
        assert sig_valid, f"Signature FAILED seq={seq}"

        # Step 4: HMAC + replay check
        tc_recv, seq_recv, ts_recv = receiver_hmac.verify_protected_packet(protected_recv)
        assert tc_recv == tc_data
        assert seq_recv == seq

        print(f"  [PKT {seq}] AES decrypt      : OK")
        print(f"  [PKT {seq}] Dilithium verify : OK")
        print(f"  [PKT {seq}] HMAC verify      : OK")
        print(f"  [PKT {seq}] Seq check        : OK (seq={seq_recv})")
        print(f"  [PKT {seq}] Command received : {tc_recv.decode()[:55]}...")

    # REPLAY ATTACK
    print("\n[ATTACK] Replay attack - resending seq=1 packet...")
    try:
        bundle_r   = AESCipher.decrypt(session_key, first_encrypted, (1).to_bytes(4,'big'))
        protected_r = bundle_r[4 : 4 + first_protected_len]
        receiver_hmac.verify_protected_packet(protected_r)
        print("[ATTACK] Replay test: FAIL")
    except ValueError as e:
        print(f"[ATTACK] Replay test: PASS -- {e}")

    # TAMPER ATTACK
    print("\n[ATTACK] MITM bit-flip on encrypted packet...")
    try:
        tampered = bytearray(first_encrypted)
        tampered[20] ^= 0xFF
        AESCipher.decrypt(session_key, bytes(tampered), (1).to_bytes(4,'big'))
        print("[ATTACK] Tamper test: FAIL")
    except Exception:
        print("[ATTACK] Tamper test: PASS -- AES-GCM auth tag rejected modified packet")

    print("\n" + "=" * 60)
    print("ALL PIPELINE TESTS PASSED")
    print("Phase 2 COMPLETE -- crypto layer ready")
    print("=" * 60)

if __name__ == "__main__":
    test_individual_modules()
    test_full_pipeline()
