import numpy as np
import hashlib
import json
import time
import oqs

print("=" * 60)
print("Phase g: Aggregate Signature Generation and Verification")
print("  (Scalar H3 coefficients + element-wise verification)")
print("=" * 60)

# ─────────────────────────────────────────
# Load system parameters, keys, and phase_e results
# ─────────────────────────────────────────
with open("system_init.json", "r") as f:
    init_data = json.load(f)

with open("ha_keys.json", "r") as f:
    ha_data = json.load(f)

with open("user_keys.json", "r") as f:
    user_data = json.load(f)

with open("phase_e_results.json", "r") as f:
    patient_results = json.load(f)

PARAMS = init_data["params"]
A = np.array(init_data["A"], dtype=np.int64)

n = PARAMS["n"]
m = PARAMS["m"]
q = PARAMS["q"]
beta = PARAMS["beta"]

T = np.array(ha_data["combined_public_key_T"], dtype=np.int64)
PIDu = np.array(user_data["PIDu"], dtype=np.int64)

K = len(patient_results)

print(f"Patients to aggregate: {K}")

# ─────────────────────────────────────────
# Utility functions
# ─────────────────────────────────────────
def H1(data: bytes, size: int, q: int = q):
    result = []
    for i in range(size):
        h = hashlib.sha256(data + i.to_bytes(4, 'big')).digest()
        val = int.from_bytes(h[:8], 'big') % q
        result.append(val)
    return np.array(result, dtype=np.int64)


def H2(data: bytes, size: int, q: int = q):
    """Hash to full vector mod q (size elements)."""
    result = []
    for i in range(size):
        h = hashlib.sha256(b"H2:" + data + i.to_bytes(4, 'big')).digest()
        val = int.from_bytes(h[:8], 'big') % q
        result.append(val)
    return np.array(result, dtype=np.int64)


def H3(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def check_norm(v, bound, q):
    """Check infinity norm (signed interpretation mod q)."""
    signed = np.where(v > q // 2, v.astype(np.int64) - q, v.astype(np.int64))
    max_norm = int(np.max(np.abs(signed)))
    return max_norm, max_norm < bound


# ─────────────────────────────────────────
# Step 1: Individual verification
# Equation: A * sigma_k - c_star_k * T == w_star_k (mod q)  (element-wise)
# ─────────────────────────────────────────
print(f"\n--- Individual Signature Verification ---")

verified = []
norm_warnings = 0

t0_verify = time.time()

for k in range(K):
    res = patient_results[k]

    sigma_k = np.array(res["sigma_i"], dtype=np.int64)
    c_star_k = np.array(res["c_star"], dtype=np.int64)
    w_star_k = np.array(res["w_star"], dtype=np.int64)

    # Norm check on sigma_k
    sigma_norm, norm_ok = check_norm(sigma_k, beta, q)
    if not norm_ok:
        norm_warnings += 1

    # Verification equation: A * sigma_k - c_star_k * T = w_star_k (element-wise)
    Az = A.dot(sigma_k) % q
    cT = (c_star_k * T) % q
    lhs = (Az - cT + q) % q

    eq_ok = np.array_equal(lhs, w_star_k % q)

    verified.append({
        "patient_id": res["patient_id"],
        "norm": sigma_norm,
        "norm_ok": norm_ok,
        "equation_ok": eq_ok
    })

    if (k + 1) % 200 == 0 or k == 0:
        print(f"  Patient {res['patient_id']}: norm={sigma_norm}, eq={'OK' if eq_ok else 'FAIL'}")

t_verify = (time.time() - t0_verify) * 1000

print(f"  Verified: {K}, norm warnings: {norm_warnings}")
print(f"  Verification time: {t_verify:.2f} ms ({t_verify/K:.4f} ms/patient)")

# ─────────────────────────────────────────
# Step 2: Compute tagged H3 aggregation coefficients
# o_k = H3(T || all_w_star || all_mu || k) mod q  (scalar)
# Tagged coefficients prevent rogue-key attacks
# ─────────────────────────────────────────
print(f"\n--- Tagged H3 Aggregation Coefficients ---")

t0_agg = time.time()

# Build shared tag from all w_star and mu values
tag_parts = b"agg"
for k in range(K):
    res = patient_results[k]
    tag_parts += np.array(res["w_star"], dtype=np.int64).tobytes()
    tag_parts += np.array(res["mu_i"], dtype=np.int64).tobytes()

agg_coeffs = []
for k in range(K):
    ok_hash = H3(tag_parts + k.to_bytes(4, 'big'))
    ok = int.from_bytes(ok_hash[:8], 'big') % q
    agg_coeffs.append(ok)

print(f"  Computed {K} scalar aggregation coefficients")

# ─────────────────────────────────────────
# Step 3: Aggregate signature computation
# sigma_agg = sum( o_k * sigma_k ) mod q   (size m, scalar * vector)
# c_agg     = sum( o_k * c_star_k ) mod q  (size n, scalar * vector)
# w_agg     = sum( o_k * w_star_k ) mod q  (size n, scalar * vector)
# ─────────────────────────────────────────
print(f"\n--- Aggregate Signature Computation ---")

sigma_agg = np.zeros(m, dtype=np.int64)
c_agg = np.zeros(n, dtype=np.int64)
w_agg = np.zeros(n, dtype=np.int64)

for k in range(K):
    res = patient_results[k]
    sigma_k = np.array(res["sigma_i"], dtype=np.int64)
    c_star_k = np.array(res["c_star"], dtype=np.int64)
    w_star_k = np.array(res["w_star"], dtype=np.int64)
    ok = agg_coeffs[k]

    sigma_agg = (sigma_agg + ok * sigma_k) % q
    c_agg = (c_agg + ok * c_star_k) % q
    w_agg = (w_agg + ok * w_star_k) % q

    if (k + 1) % 200 == 0 or k == 0:
        print(f"  Aggregated {k+1}/{K}")

t_agg = (time.time() - t0_agg) * 1000

# Norm check on aggregate
agg_norm, agg_norm_ok = check_norm(sigma_agg, beta * K, q)
print(f"  sigma_agg norm    : {agg_norm}")
print(f"  Aggregation time  : {t_agg:.2f} ms ({t_agg/K:.4f} ms/patient)")

# ─────────────────────────────────────────
# Step 4: Aggregate verification
# A * sigma_agg - c_agg * T == w_agg (mod q)  (element-wise)
# ─────────────────────────────────────────
print(f"\n--- Aggregate Signature Verification ---")

t0_agg_verify = time.time()

Az_agg = A.dot(sigma_agg) % q
cT_agg = (c_agg * T) % q
lhs_agg = (Az_agg - cT_agg + q) % q

agg_verified = np.array_equal(lhs_agg, w_agg % q)

t_agg_verify = (time.time() - t0_agg_verify) * 1000

print(f"  Verification: {'OK' if agg_verified else 'FAIL'}")
print(f"  Verification time: {t_agg_verify:.2f} ms")

# ─────────────────────────────────────────
# Step 5: ML-DSA-65 signature on aggregate for blockchain
# ─────────────────────────────────────────
print(f"\n--- ML-DSA-65 Signing for Blockchain ---")

with open("device_keys.json", "r") as f:
    device_keys = json.load(f)

mldsa = oqs.Signature("ML-DSA-65", secret_key=bytes.fromhex(device_keys["secret_key"]))

t0_mldsa = time.time()

agg_data = sigma_agg.tobytes() + c_agg.tobytes() + w_agg.tobytes()
mldsa_sig = mldsa.sign(agg_data)

t_mldsa = (time.time() - t0_mldsa) * 1000
print(f"  ML-DSA sign time: {t_mldsa:.2f} ms")

# ─────────────────────────────────────────
# Prepare output
# ─────────────────────────────────────────
patient_records = []
for k in range(K):
    res = patient_results[k]
    patient_records.append({
        "patient_id": res["patient_id"],
        "Ci_hex": res["Ci_hex"],
        "mu_i": res["mu_i"],
        "L_i": res["L_i"],
        "TSu": res["TSu"],
        "c_star": res["c_star"],
        "w_star": res["w_star"]
    })

output = {
    "K": K,
    "sigma_agg": sigma_agg.tolist(),
    "c_agg": c_agg.tolist(),
    "w_agg": w_agg.tolist(),
    "mldsa_signature": mldsa_sig.hex(),
    "device_id": user_data["device_id"],
    "PIDu": PIDu.tolist(),
    "agg_verified": bool(agg_verified),
    "patient_records": patient_records,
    "timing": {
        "individual_verify_ms": round(t_verify, 2),
        "aggregation_ms": round(t_agg, 2),
        "agg_verify_ms": round(t_agg_verify, 2),
        "mldsa_sign_ms": round(t_mldsa, 2),
        "per_patient_verify_ms": round(t_verify / K, 4),
        "per_patient_agg_ms": round(t_agg / K, 4)
    }
}

with open("phase_g_results.json", "w") as f:
    json.dump(output, f)

# ─────────────────────────────────────────
# Summary
# ─────────────────────────────────────────
print(f"\n{'='*60}")
print(f"RESULTS - {K} patients aggregated")
print(f"{'='*60}")
print(f"Individual verification : {t_verify:.2f} ms total ({t_verify/K:.4f} ms/patient)")
print(f"Aggregation             : {t_agg:.2f} ms total ({t_agg/K:.4f} ms/patient)")
print(f"Aggregate verification  : {t_agg_verify:.2f} ms")
print(f"ML-DSA-65 signing       : {t_mldsa:.2f} ms")
print(f"Aggregate verified      : {'YES' if agg_verified else 'NO'}")
print(f"Norm warnings           : {norm_warnings}")
print(f"\nAggregate size:")
print(f"  sigma_agg : {m} elements")
print(f"  c_agg     : {n} elements")
print(f"  w_agg     : {n} elements")
print(f"  Total     : {m + 2*n} elements ({(m + 2*n) * 4 / 1024:.1f} KB at 4 bytes each)")
print(f"\nResults saved: phase_g_results.json")
