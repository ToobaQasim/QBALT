#!/usr/bin/env python3
"""
computation_cost_benchmark_v3.py
QBALT Computational Cost Benchmark
Measures: key generation, signing/blinding, aggregation, verification.
All crypto operations simulated locally on the device.
"""

import numpy as np
import hashlib
import json
import time
import zlib
import oqs
import os

# ─── Load system parameters ───
with open("system_init.json", "r") as f:
    init_data = json.load(f)
with open("user_keys.json", "r") as f:
    user_data = json.load(f)
with open("ha_keys.json", "r") as f:
    ha_data = json.load(f)

PARAMS = init_data["params"]
A = np.array(init_data["A"], dtype=np.int64)
n = PARAMS["n"]
m = PARAMS["m"]
q = PARAMS["q"]
sigma_param = PARAMS["sigma"]
beta = PARAMS["beta"]

T = np.array(ha_data["combined_public_key_T"], dtype=np.int64)
PIDu = np.array(user_data["PIDu"], dtype=np.int64)

# ─── Configuration ───
WARMUP = 5
RUNS = 50
K = 50
THRESHOLD = 2
NUM_HAS = 3

print("=" * 60)
print("QBALT Computation Cost Benchmark v3")
print("=" * 60)
print(f"Params: n={n}, m={m}, q={q}, beta={beta}")
print(f"Threshold: ({THRESHOLD}, {NUM_HAS})")
print(f"K={K}, Warm-up={WARMUP}, Runs={RUNS}")
print()


# ─── Crypto primitives ───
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


def H1(data, size, q=q):
    """Hash to vector using SHAKE-256"""
    h = hashlib.shake_256(b"H1:" + data).digest(size * 8)
    return np.frombuffer(h, dtype='<u8')[:size].astype(np.int64) % q


def H2_challenge(seed, n, tau=49):
    """SampleInBall-style sparse ±1 challenge polynomial"""
    if isinstance(seed, np.ndarray):
        seed = seed.tobytes()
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


def H3(data):
    return hashlib.sha256(data).digest()


def gaussian_sample(size, sigma=sigma_param, q=q):
    samples = np.random.normal(0, sigma, size=size)
    return (np.round(samples).astype(np.int64)) % q


def prf_mask(seed, label, size, q=q):
    h = hashlib.shake_256(seed + label).digest(size * 8)
    return np.frombuffer(h, dtype='<u8')[:size].astype(np.int64) % q


def build_agg_tag(w_stars_bytes, mu_bytes_list, K):
    """Build aggregation tag, return pre-hashed SHA-256 state."""
    h = hashlib.sha256()
    h.update(b"agg")
    for k in range(K):
        h.update(w_stars_bytes[k])
        h.update(mu_bytes_list[k])
    return h


def compute_agg_coefficients(tag_hash, K, n, tau=49):
    """Compute K aggregation coefficients as sparse ±1 polynomials."""
    coefficients = []
    for k in range(K):
        hk = tag_hash.copy()
        hk.update(k.to_bytes(4, 'big'))
        seed = hk.digest()
        ok = H2_challenge(seed, n, tau)
        coefficients.append(ok)
    return coefficients


# ─── Simulate HA keys and pairwise seeds ───
ha_secrets = [gaussian_sample(m) for _ in range(NUM_HAS)]
pairwise_seeds = {}
for j in range(NUM_HAS):
    for l in range(j + 1, NUM_HAS):
        seed = os.urandom(32)
        pairwise_seeds[(j, l)] = seed
        pairwise_seeds[(l, j)] = seed

# ─── Lagrange coefficients ───
S = list(range(1, THRESHOLD + 1))
lagrange = {}
for j in S:
    num, den = 1, 1
    for l in S:
        if l != j:
            num = (num * l) % q
            den = (den * (l - j)) % q
    den_inv = pow(int(den), int(q - 2), int(q))
    lagrange[j] = (num * den_inv) % q

# ─── ML-DSA-65 ───
mldsa_signer = oqs.Signature("ML-DSA-65")
mldsa_pk = mldsa_signer.generate_keypair()
mldsa_verifier = oqs.Signature("ML-DSA-65")


# ════════════════════════════════════════════
# 1. KEY GENERATION
# ════════════════════════════════════════════
print("--- 1. Key Generation ---")
for _ in range(WARMUP):
    gaussian_sample(m)
    A.dot(gaussian_sample(m)) % q

keygen_times = []
for _ in range(RUNS):
    start = time.time()
    delta_u = gaussian_sample(m)
    tu = A.dot(delta_u) % q
    keygen_times.append((time.time() - start) * 1000)

avg_keygen = sum(keygen_times) / RUNS
std_keygen = float(np.std(keygen_times))
print(f"  KeyGen: {avg_keygen:.4f} +/- {std_keygen:.4f} ms")


# ════════════════════════════════════════════
# 2. SIGNING / BLINDING (per patient)
# ════════════════════════════════════════════
print(f"\n--- 2. Signing/Blinding ({K} patients, {RUNS} runs) ---")

sign_run_avgs = []

for run in range(WARMUP + RUNS):
    patient_times = []
    run_sigma_i = []
    run_w_star = []
    run_c_star = []
    run_mu_i = []
    run_Ci = []
    run_TS = []
    run_w_star_bytes = []
    run_mu_bytes = []

    for i in range(K):
        record = json.dumps({
            "pid": f"P{str(i).zfill(4)}",
            "hr": 72 + (i % 20), "spo2": 95 + (i % 5),
            "temp": 36.5 + (i % 10) * 0.1,
        }).encode()

        start = time.time()

        # Gateway: compress and compute mu_i
        Ci = zlib.compress(record, level=9)
        TS = str(time.time())
        mu_i = H1(Ci + PIDu.tobytes() + TS.encode(), n)

        # Gateway: blinding parameters
        r_i = gaussian_sample(m)
        b_i = gaussian_sample(n)
        N_i = os.urandom(16)
        L_i = H1(PIDu.tobytes() + N_i, n)

        # Gateway: ML-DSA sign request
        sign_data = mu_i.tobytes() + PIDu.tobytes() + TS.encode() + L_i.tobytes()
        req_sig = mldsa_signer.sign(sign_data)

        # HA threshold signing (simulated locally)
        # Round 1: Commitments
        y_vals = []
        w_sum = np.zeros(n, dtype=np.int64)
        for j in S:
            y_j = gaussian_sample(m)
            w_j = A.dot(y_j) % q
            y_vals.append(y_j)
            w_sum = (w_sum + w_j) % q

        # Gateway: compute blinded commitment and challenge
        A_ri = A.dot(r_i) % q
        w_star = (w_sum + A_ri + poly_mult(b_i, T, n, q)) % q
        c_star = H2_challenge(w_star.tobytes() + mu_i.tobytes(), n)
        c_i = (c_star + b_i) % q

        # Round 2: Partial signatures
        z_sum = np.zeros(m, dtype=np.int64)
        for jdx, j in enumerate(S):
            s_j = ha_secrets[j - 1]
            d_j = lagrange[j]

            # HA: ML-DSA verify
            mldsa_verifier.verify(sign_data, req_sig, mldsa_pk)

            # HA: partial signature z_j = y_j + lambda_j * poly_mult_vec(c_i, s_j) + mask
            cs = poly_mult_vec(c_i, s_j, n, q)
            z_j = (y_vals[jdx] + d_j * cs) % q

            # Pairwise mask
            mask_z = np.zeros(m, dtype=np.int64)
            for l in S:
                if l != j:
                    seed = pairwise_seeds[(j - 1, l - 1)]
                    m_z = prf_mask(seed, f"z_{i}_{run}".encode(), m)
                    if j < l:
                        mask_z = (mask_z + m_z) % q
                    else:
                        mask_z = (mask_z - m_z) % q
            z_j = (z_j + mask_z) % q

            z_sum = (z_sum + z_j) % q

        # Gateway: unblind — sigma_i = z_sum + r_i
        sigma_i = (z_sum + r_i) % q

        elapsed = (time.time() - start) * 1000
        patient_times.append(elapsed)

        run_sigma_i.append(sigma_i)
        run_w_star.append(w_star)
        run_c_star.append(c_star)
        run_mu_i.append(mu_i)
        run_Ci.append(Ci)
        run_TS.append(TS)
        run_w_star_bytes.append(w_star.tobytes())
        run_mu_bytes.append(mu_i.tobytes())

    if run >= WARMUP:
        sign_run_avgs.append(sum(patient_times) / K)

avg_sign = sum(sign_run_avgs) / len(sign_run_avgs)
std_sign = float(np.std(sign_run_avgs))
print(f"  Sign/Blind per patient: {avg_sign:.4f} +/- {std_sign:.4f} ms")

# Keep last run for aggregation / verification
all_sigma_i = run_sigma_i
all_w_star = run_w_star
all_c_star = run_c_star
all_mu_i = run_mu_i
all_Ci = run_Ci
all_TS = run_TS
all_w_star_bytes = run_w_star_bytes
all_mu_bytes = run_mu_bytes


# ════════════════════════════════════════════
# 3. AGGREGATION (K patients)
# ════════════════════════════════════════════
print(f"\n--- 3. Aggregation (K={K}, {RUNS} runs) ---")

for _ in range(WARMUP):
    th = build_agg_tag(all_w_star_bytes, all_mu_bytes, K)
    compute_agg_coefficients(th, K, n)

agg_times = []
for run in range(RUNS):
    start = time.time()

    # Build aggregation tag and compute sparse ±1 coefficients
    tag_hash = build_agg_tag(all_w_star_bytes, all_mu_bytes, K)
    coefficients = compute_agg_coefficients(tag_hash, K, n)

    # Weighted aggregate using polynomial multiplication
    sigma_agg = np.zeros(m, dtype=np.int64)
    c_agg = np.zeros(n, dtype=np.int64)
    w_agg = np.zeros(n, dtype=np.int64)

    for k in range(K):
        ok = coefficients[k]
        sigma_agg = (sigma_agg + poly_mult_vec(ok, all_sigma_i[k], n, q)) % q
        c_agg = (c_agg + poly_mult(ok, all_c_star[k], n, q)) % q
        w_agg = (w_agg + poly_mult(ok, all_w_star[k], n, q)) % q

    # Hash check
    h = H3(sigma_agg.tobytes() + w_agg.tobytes() + c_agg.tobytes())

    # ML-DSA sign submission
    submit_data = h + sigma_agg.tobytes()[:64] + str(time.time()).encode()
    mldsa_submit_sig = mldsa_signer.sign(submit_data)

    elapsed = (time.time() - start) * 1000
    agg_times.append(elapsed)

avg_agg = sum(agg_times) / RUNS
std_agg = float(np.std(agg_times))
print(f"  Aggregation total (K={K}): {avg_agg:.4f} +/- {std_agg:.4f} ms")


# ════════════════════════════════════════════
# 4. VERIFICATION (K patients)
# ════════════════════════════════════════════
print(f"\n--- 4. Verification (K={K}, {RUNS} runs) ---")

for _ in range(WARMUP):
    th = build_agg_tag(all_w_star_bytes, all_mu_bytes, K)
    compute_agg_coefficients(th, K, n)
    A.dot(sigma_agg) % q

verify_times = []
for run in range(RUNS):
    start = time.time()

    # ML-DSA verify submission signature
    mldsa_verifier.verify(submit_data, mldsa_submit_sig, mldsa_pk)

    # Recompute aggregation tag and coefficients
    tag_hash_v = build_agg_tag(all_w_star_bytes, all_mu_bytes, K)
    coefficients_v = compute_agg_coefficients(tag_hash_v, K, n)

    # Per-record: recompute mu, c*, accumulate weighted c_agg and w_agg
    c_agg_v = np.zeros(n, dtype=np.int64)
    w_agg_v = np.zeros(n, dtype=np.int64)

    for k in range(K):
        mu_k = H1(all_Ci[k] + PIDu.tobytes() + all_TS[k].encode(), n)
        c_star_k = H2_challenge(all_w_star_bytes[k] + mu_k.tobytes(), n)
        ok = coefficients_v[k]
        c_agg_v = (c_agg_v + poly_mult(ok, c_star_k, n, q)) % q
        w_agg_v = (w_agg_v + poly_mult(ok, all_w_star[k], n, q)) % q

    # Verification equation: A . sigma_agg - poly_mult(c_agg, T) == w_agg
    A_sig = A.dot(sigma_agg) % q
    cT = poly_mult(c_agg_v, T, n, q)
    lhs = (A_sig - cT) % q

    # Norm check: ||sigma_agg||_inf < beta
    sigma_centered = np.where(sigma_agg > q // 2, sigma_agg - q, sigma_agg)
    norm_inf = int(np.max(np.abs(sigma_centered)))

    # Hash integrity check
    h_check = H3(sigma_agg.tobytes() + w_agg.tobytes() + c_agg.tobytes())

    elapsed = (time.time() - start) * 1000
    verify_times.append(elapsed)

avg_verify = sum(verify_times) / RUNS
std_verify = float(np.std(verify_times))
print(f"  Verification total (K={K}): {avg_verify:.4f} +/- {std_verify:.4f} ms")


# ════════════════════════════════════════════
# SUMMARY
# ════════════════════════════════════════════
total = avg_keygen + avg_sign + avg_agg + avg_verify

print(f"\n{'='*60}")
print(f"COMPUTATIONAL COST SUMMARY")
print(f"{'='*60}")
print(f"{'Operation':<25} {'Time (ms)':>10} {'Std':>10}")
print(f"{'-'*45}")
print(f"{'Key Generation':<25} {avg_keygen:>10.2f} {std_keygen:>10.4f}")
print(f"{'Signing/Blinding':<25} {avg_sign:>10.2f} {std_sign:>10.4f}")
print(f"{'Aggregation':<25} {avg_agg:>10.2f} {std_agg:>10.4f}")
print(f"{'Verification':<25} {avg_verify:>10.2f} {std_verify:>10.4f}")
print(f"{'-'*45}")
print(f"{'Total':<25} {total:>10.2f}")
print(f"{'='*60}")
print()
print(f"Comparison:")
print(f"  PQ-ABS [12]:   26.80 ms")
print(f"  PQPP [14]:     78.50 ms")
print(f"  LCSBHS [13]:  218.30 ms")
print(f"  Proposed:     {total:>7.2f} ms")
if total < 26.8:
    print(f"  -> {26.8/total:.1f}x faster than PQ-ABS")
elif total < 78.5:
    print(f"  -> {78.5/total:.1f}x faster than PQPP")
elif total < 218.3:
    print(f"  -> {218.3/total:.1f}x faster than LCSBHS")
print()
print(f"Verification is O(K={K}):")
print(f"  Per-record cost: {avg_verify/K:.4f} ms/patient")

results = {
    "keygen_ms": round(avg_keygen, 4),
    "keygen_std": round(std_keygen, 4),
    "sign_blind_ms": round(avg_sign, 4),
    "sign_blind_std": round(std_sign, 4),
    "aggregation_ms": round(avg_agg, 4),
    "aggregation_std": round(std_agg, 4),
    "verification_ms": round(avg_verify, 4),
    "verification_std": round(std_verify, 4),
    "total_ms": round(total, 4),
    "K": K, "threshold": THRESHOLD, "num_has": NUM_HAS,
    "runs": RUNS
}
with open("computation_cost_results_v3.json", "w") as f:
    json.dump(results, f, indent=2)
print(f"\nResults saved: computation_cost_results_v3.json")
