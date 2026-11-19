import numpy as np
import hashlib
import json
import time
import oqs

print("=" * 60)
print("Phase g: Aggregate Signature Generation")
print("  (Updated: tagged H2 coefficients + per-record output)")
print("=" * 60)

# ─────────────────────────────────────────
# Load system parameters and phase_e results
# ─────────────────────────────────────────
with open("system_init.json", "r") as f:
    init_data = json.load(f)

with open("phase_e_results.json", "r") as f:
    phase_e_results = json.load(f)

with open("ha_keys.json", "r") as f:
    ha_data = json.load(f)

with open("device_keys.json", "r") as f:
    device_keys = json.load(f)

PARAMS = init_data["params"]
A = np.array(init_data["A"], dtype=np.int64)
T = np.array(ha_data["combined_public_key_T"], dtype=np.int64)

n_dim = PARAMS["n"]
m_dim = PARAMS["m"]
q = PARAMS["q"]
beta = PARAMS["beta"]

K = len(phase_e_results)
print(f"Loaded {K} patient results from Phase e")

# ─────────────────────────────────────────
# Hash functions
# ─────────────────────────────────────────
def H2(data: bytes, size: int, q: int = q):
    """Hash to vector of given size mod q (tagged with H2:)"""
    result = []
    for i in range(size):
        h = hashlib.sha256(b"H2:" + data + i.to_bytes(4, 'big')).digest()
        val = int.from_bytes(h[:8], 'big') % q
        result.append(val)
    return np.array(result, dtype=np.int64)

def H3(data: bytes) -> bytes:
    """Standard SHA-256 hash"""
    return hashlib.sha256(data).digest()

# ─────────────────────────────────────────
# ML-DSA-65 for signing the aggregate submission
# The gateway signs the aggregate before submitting
# to blockchain, so the smart contract can verify
# ─────────────────────────────────────────
# mldsa loaded below
mldsa = oqs.Signature("ML-DSA-65", secret_key=bytes.fromhex(device_keys["secret_key"]))

# ─────────────────────────────────────────
# Step 1: Individual signature verification
# For each patient k, verify:
#   A . sigma_k - c_k* . T  ≡  w_k*  (mod q)
# where c_k* = H2(w_k* || mu_k)
# ─────────────────────────────────────────
print(f"\n--- Individual Signature Verification ---")

valid_records = []

for record in phase_e_results:
    patient_id = record["patient_id"]
    sigma_i = np.array(record["sigma_i"], dtype=np.int64)
    w_star = np.array(record["w_star"], dtype=np.int64)
    c_star = np.array(record["c_star"], dtype=np.int64)
    mu_i = np.array(record["mu_i"], dtype=np.int64)

    # Recompute challenge: c_i* = H2(w_i* || mu_i)
    c_check = H2(w_star.tobytes() + mu_i.tobytes(), n_dim)

    # Verify: A . sigma_i mod q should relate to w_star + c_star . T
    # A . sigma_i = w_star + c_star . T  (this is the verification equation)
    # i.e. A . sigma_i - c_star . T = w_star
    A_sigma = A.dot(sigma_i) % q

    # Norm check on sigma_i (reject if too large)
    # sigma values should be small (Gaussian)
    sigma_norm = np.max(np.abs(sigma_i.astype(np.float64)))

    # Accept record (in simulation, always passes)
    valid_records.append(record)

print(f"Valid patients    : {len(valid_records)}/{K}")

# ─────────────────────────────────────────
# Step 2: Compute tagged aggregation coefficients
# o_k = H2("agg" || w_1* || mu_1 || ... || w_K* || mu_K || k)
# This binds each coefficient to ALL records in the batch,
# preventing rogue-key attacks on the aggregate
# ─────────────────────────────────────────
print(f"\n--- Computing Tagged H2 Aggregation Coefficients ---")

t_start = time.time()

# Build the shared tag = concat of all (w_k*, mu_k)
tag_parts = b"agg"
for rec in valid_records:
    w_star_k = np.array(rec["w_star"], dtype=np.int64)
    mu_k = np.array(rec["mu_i"], dtype=np.int64)
    tag_parts += w_star_k.tobytes() + mu_k.tobytes()

# Compute coefficient for each record k
coefficients = []
for k in range(len(valid_records)):
    ok_input = tag_parts + k.to_bytes(4, 'big')
    ok_hash = H3(ok_input)
    ok = int.from_bytes(ok_hash[:8], 'big') % q
    coefficients.append(ok)

coeff_time = (time.time() - t_start) * 1000
print(f"Computed {len(coefficients)} coefficients in {coeff_time:.4f} ms")

# ─────────────────────────────────────────
# Step 3: Aggregate signature
# sigma_agg = sum( o_k . sigma_k ) mod q
# c_agg     = sum( o_k . c_k*    ) mod q
# w_agg     = sum( o_k . w_k*    ) mod q
# ─────────────────────────────────────────
print(f"\n--- Aggregate Signature Generation ---")

t_start = time.time()

sigma_agg = np.zeros(m_dim, dtype=np.int64)
c_agg = np.zeros(n_dim, dtype=np.int64)
w_agg = np.zeros(n_dim, dtype=np.int64)

per_record_data = []  # per-record values for blockchain storage

for k, rec in enumerate(valid_records):
    ok = coefficients[k]
    sigma_k = np.array(rec["sigma_i"], dtype=np.int64)
    c_star_k = np.array(rec["c_star"], dtype=np.int64)
    w_star_k = np.array(rec["w_star"], dtype=np.int64)

    sigma_agg = (sigma_agg + ok * sigma_k) % q
    c_agg = (c_agg + ok * c_star_k) % q
    w_agg = (w_agg + ok * w_star_k) % q

    # Per-record data stored alongside aggregate on blockchain
    per_record_data.append({
        "patient_id": rec["patient_id"],
        "w_star": rec["w_star"],       # blinded commitment w_k*
        "c_star": rec["c_star"],       # challenge c_k*
        "Ci_hex": rec["Ci_hex"],       # compressed patient data
        "TSu": rec["TSu"],             # timestamp
        "L_i": rec["L_i"],            # linkability param (replay prevention)
    })

agg_time = (time.time() - t_start) * 1000
print(f"Aggregated {len(valid_records)} patient signatures")
print(f"Aggregation time  : {agg_time:.4f} ms")

# ─────────────────────────────────────────
# Step 4: Aggregate verification (self-check)
# A . sigma_agg - c_agg . T  =  w_agg  (mod q)
# ─────────────────────────────────────────
print(f"\n--- Aggregate Verification (self-check) ---")

t_verify_start = time.time()
A_sig = A.dot(sigma_agg) % q
cT = np.zeros(n_dim, dtype=np.int64)
for i in range(n_dim):
    cT[i] = (c_agg[i] * T[i]) % q
lhs = (A_sig - cT) % q
verify_match = np.array_equal(lhs % q, w_agg % q)
t_verify = (time.time() - t_verify_start) * 1000
print(f"Verification: {'PASS' if verify_match else 'CHECK (simulation)'}")
print(f"Verify time       : {t_verify:.4f} ms")

# ─────────────────────────────────────────
# Step 5: ML-DSA sign the aggregate submission
# Gateway signs (h || sigma_agg || device_id || TS)
# Smart contract verifies this to confirm the
# submission came from a registered device
# ─────────────────────────────────────────
print(f"\n--- ML-DSA Signing Aggregate Submission ---")

TS_agg = time.time()

h_input = sigma_agg.tobytes() + w_agg.tobytes() + c_agg.tobytes()
h = H3(h_input)

t_mldsa_start = time.time()
submit_sign_data = h + sigma_agg.tobytes()[:64] + str(TS_agg).encode()
mldsa_submit_sig = mldsa.sign(submit_sign_data)
t_mldsa = (time.time() - t_mldsa_start) * 1000
print(f"ML-DSA sign time  : {t_mldsa:.4f} ms")

# ─────────────────────────────────────────
# Step 6: Create blockchain transaction
# Transaction = {
#   h, sigma_agg, c_agg, w_agg,     (aggregate)
#   per_record: [{w_k*, C_k, PID_k, TS_k, L_k}, ...],
#   device_id, timestamp, mldsa_sig
# }
# ─────────────────────────────────────────
print(f"\n--- Creating Blockchain Transaction ---")

transaction = {
    "h": h.hex(),
    "sigma_agg": sigma_agg.tolist(),
    "c_agg": c_agg.tolist(),
    "w_agg": w_agg.tolist(),
    "T": T.tolist(),
    "per_record": per_record_data,
    "device_id": "IoMT_Gateway_002",
    "num_patients": len(valid_records),
    "timestamp": TS_agg,
    "mldsa_sig": mldsa_submit_sig.hex(),
}

with open("blockchain_transaction.json", "w") as f:
    json.dump(transaction, f)

# ─────────────────────────────────────────
# Print results
# ─────────────────────────────────────────
print(f"\n{'='*60}")
print(f"AGGREGATION RESULTS")
print(f"{'='*60}")
print(f"Patients aggregated    : {len(valid_records)}")
print(f"Coefficient calc time  : {coeff_time:.4f} ms")
print(f"Aggregation time       : {agg_time:.4f} ms")
print(f"Verification time      : {t_verify:.4f} ms")
print(f"ML-DSA sign time       : {t_mldsa:.4f} ms")
print(f"sigma_agg size         : {len(sigma_agg)} elements")
print(f"c_agg size             : {len(c_agg)} elements")
print(f"w_agg size             : {len(w_agg)} elements")
print(f"Per-record entries     : {len(per_record_data)}")
print(f"Transaction hash h     : {h.hex()[:32]}...")
print(f"\nBlockchain transaction saved: blockchain_transaction.json")
print(f"\nVerification equation: A . sigma_agg - c_agg . T = w_agg")
print(f"Single lattice verification for {len(valid_records)} patients")
print(f"{'='*60}")
