import numpy as np
import hashlib
import json
import time
import oqs

print("=" * 60)
print("Phase g: Aggregate Signature Generation and Verification")
print("  (Sparse H2 coefficients + poly_mult verification)")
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
TAU = 49

print(f"Patients to aggregate: {K}")
print(f"Challenge weight tau  : {TAU}")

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


def H2_challenge(seed: bytes, n: int, tau: int = TAU):
    """Hash to sparse +/-1 polynomial with exactly tau non-zero coefficients."""
    c = [0] * n
    buf = hashlib.shake_256(seed).digest(8 + tau * 2)
    sign_bits = int.from_bytes(buf[:8], 'big')
    for i in range(tau):
        idx = n - tau + i
        raw = int.from_bytes(buf[8 + i*2 : 8 + i*2 + 2], 'big')
        j = raw % (idx + 1)
        c[idx] = c[j]
        c[j] = -1 if (sign_bits >> i) & 1 else 1
    return np.array(c, dtype=np.int64)


def poly_mult(a, b, n, q):
    """Polynomial multiplication in Z_q[x]/(x^n+1) — negacyclic convolution."""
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
    """Multiply polynomial c (size n) with module vector v (size k*n).
    Applies poly_mult to each n-block of v."""
    k = len(v) // n
    result = np.zeros(len(v), dtype=np.int64)
    for i in range(k):
        result[i*n:(i+1)*n] = poly_mult(c, v[i*n:(i+1)*n], n, q)
    return result


def check_norm(v, bound, q):
    """Check infinity norm (signed interpretation mod q)."""
    signed = np.where(v > q // 2, v.astype(np.int64) - q, v.astype(np.int64))
    max_norm = int(np.max(np.abs(signed)))
    return max_norm, max_norm < bound


# ─────────────────────────────────────────
# Step 1: Individual verification
# Equation: A * sigma_k - poly_mult_vec(c_star_k, T) == w_star_k (mod q)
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

    # Verification equation: A * sigma_k - poly_mult_vec(c_star_k, T) = w_star_k
    # Note: T is size n; we compute poly_mult(c_star_k, T, n, q)
    Az = A.dot(sigma_k) % q
    cT = poly_mult(c_star_k, T, n, q)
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
# Step 2: Compute tagged H2 aggregation coefficients
# o_k = H2_challenge(T || sigma_k || c_star_k || w_star_k || k)
# Each o_k is a sparse +/-1 polynomial (tau non-zero coefficients)
# Tagged coefficients prevent rogue-key attacks
# ─────────────────────────────────────────
print(f"\n--- Tagged H2 Aggregation Coefficients ---")

t0_agg = time.time()

agg_coeffs = []
for k in range(K):
    res = patient_results[k]
    sigma_k = np.array(res["sigma_i"], dtype=np.int64)
    c_star_k = np.array(res["c_star"], dtype=np.int64)
    w_star_k = np.array(res["w_star"], dtype=np.int64)

    tag_input = (
        T.tobytes() +
        sigma_k.tobytes() +
        c_star_k.tobytes() +
        w_star_k.tobytes() +
        k.to_bytes(4, 'big')
    )
    o_k = H2_challenge(tag_input, n)
    agg_coeffs.append(o_k)

print(f"  Computed {K} sparse +/-1 aggregation coefficients")

# ─────────────────────────────────────────
# Step 3: Aggregate signature computation
# sigma_agg = sum( poly_mult_vec(o_k, sigma_k) ) mod q   (size m)
# c_agg     = sum( poly_mult(o_k, c_star_k) )    mod q   (size n)
# w_agg     = sum( poly_mult(o_k, w_star_k) )    mod q   (size n)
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
    o_k = agg_coeffs[k]

    sigma_agg = (sigma_agg + poly_mult_vec(o_k, sigma_k, n, q)) % q
    c_agg = (c_agg + poly_mult(o_k, c_star_k, n, q)) % q
    w_agg = (w_agg + poly_mult(o_k, w_star_k, n, q)) % q

    if (k + 1) % 200 == 0 or k == 0:
        print(f"  Aggregated {k+1}/{K}")

t_agg = (time.time() - t0_agg) * 1000

# Norm check on aggregate
agg_norm, agg_norm_ok = check_norm(sigma_agg, beta * K, q)
print(f"  sigma_agg norm    : {agg_norm}")
print(f"  Aggregation time  : {t_agg:.2f} ms ({t_agg/K:.4f} ms/patient)")

# ─────────────────────────────────────────
# Step 4: Aggregate verification
# A * sigma_agg - poly_mult(c_agg, T) == w_agg (mod q)
# ─────────────────────────────────────────
print(f"\n--- Aggregate Signature Verification ---")

t0_agg_verify = time.time()

Az_agg = A.dot(sigma_agg) % q
cT_agg = poly_mult(c_agg, T, n, q)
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
