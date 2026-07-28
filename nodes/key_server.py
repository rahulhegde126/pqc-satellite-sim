# =============================================================
# key_server.py
# Runs on KEY-SERVER node (192.168.10.40)
# Serves Kyber public keys and Dilithium verify keys to all nodes
# Simple Flask HTTP server — nodes fetch keys at startup
# =============================================================

import sys, os, json
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flask import Flask, jsonify, abort
from crypto.pqc_kyber     import KyberKEM
from crypto.pqc_dilithium import DilithiumSig
from protocol.constants   import KEY_SERVER_PORT, KEYS_DIR

app = Flask(__name__)

# In-memory key store: node_name -> {kyber_pk, dilithium_vk}
KEY_STORE = {}

def generate_all_keys():
    """Generate and store key pairs for all nodes at startup."""
    nodes = ["sat_node", "gnd_station", "mcc", "attacker"]
    os.makedirs(KEYS_DIR, exist_ok=True)

    for node in nodes:
        print(f"[KEY-SERVER] Generating keys for {node}...")

        # Kyber key pair (for key exchange — only MCC needs this really)
        kyber_pk, kyber_sk = KyberKEM.generate_keypair()
        KyberKEM.save_keypair(kyber_pk, kyber_sk, node, KEYS_DIR)

        # Dilithium key pair (for authentication — all nodes need this)
        dil_vk, dil_sk = DilithiumSig.generate_keypair()
        DilithiumSig.save_keypair(dil_vk, dil_sk, node, KEYS_DIR)

        # Store public keys in memory for serving
        KEY_STORE[node] = {
            "kyber_pk"     : kyber_pk.hex(),
            "dilithium_vk" : dil_vk.hex()
        }
        print(f"[KEY-SERVER] {node}: kyber_pk={len(kyber_pk)}B "
              f"dil_vk={len(dil_vk)}B")

    print(f"[KEY-SERVER] All keys generated. Stored in {KEYS_DIR}/")


# ── API endpoints ─────────────────────────────────────────────

@app.route('/keys/<node_name>', methods=['GET'])
def get_public_keys(node_name):
    """Return public keys for a node (kyber_pk + dilithium_vk)."""
    if node_name not in KEY_STORE:
        abort(404, f"Node '{node_name}' not found")
    return jsonify({
        "node"         : node_name,
        "kyber_pk"     : KEY_STORE[node_name]["kyber_pk"],
        "dilithium_vk" : KEY_STORE[node_name]["dilithium_vk"]
    })

@app.route('/keys/<node_name>/kyber', methods=['GET'])
def get_kyber_key(node_name):
    """Return only Kyber public key for a node."""
    if node_name not in KEY_STORE:
        abort(404)
    return jsonify({
        "node"    : node_name,
        "kyber_pk": KEY_STORE[node_name]["kyber_pk"]
    })

@app.route('/keys/<node_name>/dilithium', methods=['GET'])
def get_dilithium_key(node_name):
    """Return only Dilithium verify key for a node."""
    if node_name not in KEY_STORE:
        abort(404)
    return jsonify({
        "node"        : node_name,
        "dilithium_vk": KEY_STORE[node_name]["dilithium_vk"]
    })

@app.route('/nodes', methods=['GET'])
def list_nodes():
    """List all registered nodes."""
    return jsonify({"nodes": list(KEY_STORE.keys())})

@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "ok", "nodes": len(KEY_STORE)})


if __name__ == "__main__":
    print("=" * 55)
    print("PQC SATELLITE -- KEY SERVER")
    print("=" * 55)
    generate_all_keys()
    print(f"\n[KEY-SERVER] Starting on port {KEY_SERVER_PORT}...")
    print(f"[KEY-SERVER] Endpoints:")
    print(f"  GET /keys/<node>           -- all public keys")
    print(f"  GET /keys/<node>/kyber     -- Kyber PK only")
    print(f"  GET /keys/<node>/dilithium -- Dilithium VK only")
    print(f"  GET /nodes                 -- list nodes")
    print(f"  GET /health                -- health check")
    app.run(host='0.0.0.0', port=KEY_SERVER_PORT, debug=False)
