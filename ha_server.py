"""
HA Server — runs on Windows laptop (192.168.0.19:5000)
Two-round commit-reveal protocol for threshold signing.

Round 1 (/ha/commit):
  HA verifies ML-DSA signature, generates commitment y_j,
  computes w_j = A . y_j mod q, stores y_j in session.

Round 2 (/ha/sign):
  HA receives blinded challenge c_i from gateway,
  computes z_j = y_j + lambda_j . poly_mult_vec(c_i, s_j) + mask_j
"""

from flask import Flask, request, jsonify
import numpy as np
import hashlib
import json
import oqs
import os
import uuid

app = Flask(__name__)

# ─────────────────────────────────────────
# Load system parameters and HA keys
# ─────────────────────────────────────────
with open("system_init.json", "r") as f:
    init_data = json.load(f)

with open("ha_keys.json", "r") as f:
    ha_data = json.load(f)

PARAMS = init_data["params"]
A = np.array(init_data["A"], dtype=np.int64)

n = PARAMS["n"]
m = PARAMS["m"]
q = PARAMS["q"]
sigma = PARAMS["sigma"]

T = np.array(ha_data["combined_public_key_T"], dtype=np.int64)
pairwise_seeds = ha_data["pairwise_seeds"]

print(f"HA Server started")
print(f"n={n}, m={m}, q={q}")
print(f"Combined T loaded, {len(ha_data['ha_keys'])} HAs configured")


def gaussian_sample(size, sigma=sigma, q=q):
    samples = np.random.normal(0, sigma, size=size)
    samples = np.round(samples).astype(np.int64)
    samples = samples % q
    return samples


def poly_mult(a, b, n, q):
    """Negacyclic polynomial multiplication in R_q = Z_q[x]/(x^n+1)"""
    result = np.zeros(n, dtype=np.int64)
    nz = np.nonzero(a)[0]
    for i in nz:
        ai = int(a[i])
        split = n - int(i)
        result[:split] += ai * b[int(i):]
        if int(i) > 0:
            result[split:] -= ai * b[:int(i)]
    return result % q


def poly_mult_vec(c, v, n, q):
    """Multiply challenge polynomial c by each n-block of vector v"""
    k = len(v) // n
    result = np.zeros(len(v), dtype=np.int64)
    for i in range(k):
        result[i*n:(i+1)*n] = poly_mult(c, v[i*n:(i+1)*n], n, q)
    return result


def prf_mask(seed_hex, session_id, size, q=q):
    """PRF-based mask vector: deterministic from seed + session"""
    seed = bytes.fromhex(seed_hex)
    result = []
    for i in range(size):
        h = hashlib.sha256(seed + session_id + i.to_bytes(4, 'big')).digest()
        val = int.from_bytes(h[:8], 'big') % q
        result.append(val)
    return np.array(result, dtype=np.int64)


# Session storage for commit-reveal (keyed by session_id)
sessions = {}


@app.route("/ha/commit", methods=["POST"])
def ha_commit():
    """Round 1: Verify ML-DSA request, generate commitment w_j"""
    data = request.json
    ha_id = data["ha_id"]
    device_id = data["device_id"]
    mu_i = np.array(data["mu_i"], dtype=np.int64)
    TSu = data["TSu"]
    L_i = np.array(data["L_i"], dtype=np.int64)
    PIDu = np.array(data["PIDu"], dtype=np.int64)

    # ─── Verify ML-DSA signature on request ───
    mldsa_sig = bytes.fromhex(data["mldsa_sig"])
    mldsa_pk = bytes.fromhex(data["mldsa_pk"])

    mldsa = oqs.Signature("ML-DSA-65")
    sign_data = (
        mu_i.tobytes() + PIDu.tobytes() +
        str(TSu).encode() + L_i.tobytes()
    )
    is_valid = mldsa.verify(sign_data, mldsa_sig, mldsa_pk)

    if not is_valid:
        return jsonify({"error": "ML-DSA signature verification failed"}), 401

    # ─── Generate commitment ───
    y_j = gaussian_sample(m)
    w_j = A.dot(y_j) % q

    # Store y_j in session for round 2
    session_id = uuid.uuid4().hex
    sessions[session_id] = {
        "ha_id": ha_id,
        "y_j": y_j,
        "mu_i": mu_i
    }

    return jsonify({
        "w_j": w_j.tolist(),
        "session_id": session_id,
        "ha_id": ha_id,
        "verified": True
    })


@app.route("/ha/sign", methods=["POST"])
def ha_sign():
    """Round 2: Receive blinded challenge c_i, return partial signature z_j"""
    data = request.json
    session_id = data["session_id"]
    ha_id = data["ha_id"]

    if session_id not in sessions:
        return jsonify({"error": "Invalid or expired session"}), 400

    sess = sessions.pop(session_id)
    if sess["ha_id"] != ha_id:
        return jsonify({"error": "HA ID mismatch"}), 400

    y_j = sess["y_j"]
    mu_i = sess["mu_i"]

    # c_i is the blinded challenge polynomial (length n, sparse +/-1 entries)
    c_i = np.array(data["c_i"], dtype=np.int64)

    # ─── Load this HA's keys ───
    ha_keys = ha_data["ha_keys"][ha_id]
    s_j = np.array(ha_keys["secret_key"], dtype=np.int64)
    lam_j = ha_keys["lagrange"]

    # ─── Compute partial signature ───
    # z_j = y_j + lambda_j * poly_mult_vec(c_i, s_j, n, q) mod q
    cs = poly_mult_vec(c_i, s_j, n, q)
    z_j = (y_j + lam_j * cs) % q

    # ─── Add pairwise masks ───
    session_bytes = mu_i.tobytes()[:16]
    ha_idx = int(ha_id.replace("HA", ""))

    mask = np.zeros(m, dtype=np.int64)
    for other_idx in range(1, len(ha_data["ha_keys"]) + 1):
        if other_idx == ha_idx:
            continue
        lo, hi = min(ha_idx, other_idx), max(ha_idx, other_idx)
        seed_key = f"HA{lo}_HA{hi}"
        if seed_key in pairwise_seeds:
            m_pair = prf_mask(pairwise_seeds[seed_key], session_bytes, m)
            if ha_idx < other_idx:
                mask = (mask + m_pair) % q
            else:
                mask = (mask - m_pair) % q

    z_j = (z_j + mask) % q

    return jsonify({
        "z_j": z_j.tolist(),
        "ha_id": ha_id
    })


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "has": list(ha_data["ha_keys"].keys())})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
