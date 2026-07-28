import sys, os, time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto.pqc_kyber      import KyberKEM
from crypto.pqc_dilithium  import DilithiumSig
from crypto.pqc_aes        import AESCipher
from crypto.pqc_hmac       import PacketHMAC

# ── Setup ────────────────────────────────────────────────────
mcc_kyber_pk, mcc_kyber_sk         = KyberKEM.generate_keypair()
sat_vk, sat_sk                     = DilithiumSig.generate_keypair()
kyber_ct, shared_sat               = KyberKEM.encapsulate(mcc_kyber_pk)
shared_mcc                         = KyberKEM.decapsulate(mcc_kyber_sk, kyber_ct)
assert shared_sat == shared_mcc

session_key  = AESCipher.derive_session_key(shared_sat)
hmac_key     = PacketHMAC.derive_key(session_key)
s_hmac       = PacketHMAC(hmac_key)
r_hmac       = PacketHMAC(hmac_key)

# ── SENDER SIDE ──────────────────────────────────────────────
tc_data   = b"TC:CMD=STATUS_REQUEST:SEQ=0001:TS=1700000000:PAYLOAD=0x01"
protected = s_hmac.build_protected_packet(tc_data, seq_count=1)
signature = DilithiumSig.sign(sat_sk, protected)

print(f"tc_data    len = {len(tc_data)}")
print(f"protected  len = {len(protected)}")
print(f"signature  len = {len(signature)}")

# Build bundle: 4-byte sig_size | protected | signature
sig_size_bytes = len(signature).to_bytes(4, 'big')
bundle = sig_size_bytes + protected + signature

print(f"bundle     len = {len(bundle)}")
print(f"  [0:4]  sig_size field = {int.from_bytes(bundle[:4],'big')}")
print(f"  [4:{4+len(protected)}] protected ({len(protected)} bytes)")
print(f"  [{4+len(protected)}:{len(bundle)}] signature ({len(signature)} bytes)")

aad       = (1).to_bytes(4, 'big')
encrypted = AESCipher.encrypt(session_key, bundle, aad)
print(f"encrypted  len = {len(encrypted)}")

# ── RECEIVER SIDE ────────────────────────────────────────────
bundle_recv   = AESCipher.decrypt(session_key, encrypted, aad)
print(f"\nbundle_recv len = {len(bundle_recv)}")
print(f"bundle == bundle_recv: {bundle == bundle_recv}")

sig_size_recv  = int.from_bytes(bundle_recv[:4], 'big')
protected_recv = bundle_recv[4 : 4 + len(protected)]   # use known protected len
signature_recv = bundle_recv[4 + len(protected):]

print(f"\nsig_size_recv    = {sig_size_recv}")
print(f"protected_recv len = {len(protected_recv)}")
print(f"signature_recv len = {len(signature_recv)}")
print(f"protected match  : {protected == protected_recv}")
print(f"signature match  : {signature == signature_recv}")

# Verify
result = DilithiumSig.verify(sat_vk, protected_recv, signature_recv)
print(f"\nDilithium verify : {result}")
