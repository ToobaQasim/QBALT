#!/usr/bin/env python3
"""
computation_cost_benchmark_v3.py
QBALT Computational Cost Benchmark (Updated Scheme)
Optimized:
  - SHAKE-256 for H1/H2/PRF (hash-to-vector in one call)
  - Pre-hashed tag for aggregation coefficients
    (hash 200KB once, clone state for each k)
  - Efficient byte concatenation with bytearray
  - Accumulate weighted sums without intermediate mod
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
print("QBALT Computation Cost Benchmark v3 (fully optimized)")
print("=" * 60)
print(f"Params: n={n}, m={m}, q={q}, beta={beta}")
print(f"Threshold: ({THRESHOLD}, {NUM_HAS})")
print(f"K={K}, Warm-up={WARMUP}, Runs={RUNS}")
print()

# ─── Optimized hash functions ───
def H1(data, size, q=q):
    """Hash to vector using SHAKE-256"""
    h = hashlib.shake_256(b"H1:" + data).digest(size * 8)
    return np.frombuffer(h, dtype='<u8')[:size].astype(np.int64) % q

def H2(data, size, q=q):
    """Hash to challenge vector using SHAKE-256"""
    h = hashlib.shake_256(b"H2:" + data).digest(size * 8)
    return np.frombuffer(h, dtype='<u8')[:size].astype(np.int64) % q

def H3(data):
    return hashlib.sha256(data).digest()

def gaussian_sample(size, sigma=sigma_param, q=q):
    samples = np.random.normal(0, sigma, size=size)
    return (np.round(samples).astype(np.int64)) % q

def prf_mask(seed, label, size, q=q):
    h = hashlib.shake_256(seed + label).digest(size * 8)
    return np.frombuffer(h, dtype='<u8')[:size].astype(np.int64) % q

def build_tag_hash(w_stars_bytes, mu_bytes_list, K):
    """Build the aggregation tag and return pre-hashed SHA-256 state.
    tag = "agg" || w_1*_bytes || mu_1_bytes || ... || w_K*_bytes || mu_K_bytes
    Returns the hashlib object with the tag digested, ready to .copy() and extend with k.
    """
    h = hashlib.sha256()
    h.update(b"agg")
    for k in range(K):
        h.update(w_stars_bytes[k])
        h.update(mu_bytes_list[k])
    return h

def compute_coefficients(tag_hash, K, q=q):
    """Compute o_k = H3(tag || k) using pre-hashed tag state."""
    coefficients = []
    for k in range(K):
        hk = tag_hash.copy()
        hk.update(k.to_bytes(4, 'big'))
        ok = int.from_bytes(hk.digest()[:8], 'big') % q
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
    gaussian_sample(m); A.dot(gaussian_sample(m)) % q

keygen_times = []
for _ in range(RUNS):
    start = time.time()
    delta_u = gaussian_sample(m)
    tu = A.dot(delta_u) % q
    keygen_times.append((time.time() - start) * 1000)

avg_keygen = sum(keygen_times) / RUNS
std_keygen = np.std(keygen_times)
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
    # Pre-cache tobytes for aggregation phase
    run_w_star_bytes = []
    run_mu_bytes = []

    for i in range(K):
        record = json.dumps({
            "pid": f"P{str(i).zfill(4)}",
            "hr": 72 + (i % 20), "spo2": 95 + (i % 5),
            "temp": 36.5 + (i % 10) * 0.1,
        }).encode()

        start = time.time()

        # Gateway: compress
        Ci = zlib.compress(record, level=9)

        # Gateway: mu_i
        TS = str(time.time())
        mu_i = H1(Ci + PIDu.tobytes() + TS.encode(), n)

        # Gateway: blinding
        r_i = gaussian_sample(m)
        b_i = int(np.random.randint(1, q))
        N_i = os.urandom(16)
        L_i = H1(PIDu.tobytes() + N_i, n)

        # Gateway: ML-DSA sign request
        sign_data = mu_i.tobytes() + PIDu.tobytes() + TS.encode() + L_i.tobytes()
        req_sig = mldsa_signer.sign(sign_data)

        # HA threshold signing (simulated locally)
        w_sum = np.zeros(n, dtype=np.int64)
        z_sum = np.zeros(m, dtype=np.int64)

        for j in S:
            s_j = ha_secrets[j - 1]
            d_j = lagrange[j]

            # HA: ML-DSA verify
            mldsa_verifier.verify(sign_data, req_sig, mldsa_pk)

            # HA: commitment
            y_j = gaussian_sample(m)
            w_j = A.dot(y_j) % q

            # HA: pairwise mask
            mask_z = np.zeros(m, dtype=np.int64)
            for l in S:
                if l != j:
                    seed = pairwise_seeds[(j - 1, l - 1)]
                    m_z = prf_mask(seed, f"z_{i}_{run}".encode(), m)
                    if j < l:
                        mask_z = (mask_z + m_z) % q
                    else:
                        mask_z = (mask_z - m_z) % q

            # HA: partial sig
            c_scalar = int(H3(w_j.tobytes() + mu_i.tobytes())[0]) % q
            cd = (c_scalar * d_j) % q
            z_j = (y_j + cd * s_j + mask_z) % q

            w_sum = (w_sum + w_j) % q
            z_sum = (z_sum + z_j) % q

        # Gateway: blinded commitment
        A_ri = A.dot(r_i) % q
        w_star = (w_sum + A_ri + b_i * T) % q

        # Gateway: challenge
        c_star = H2(w_star.tobytes() + mu_i.tobytes(), n)
        c_i = (c_star + b_i) % q

        # Gateway: unblind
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
std_sign = np.std(sign_run_avgs)
print(f"  Sign/Blind per patient: {avg_sign:.4f} +/- {std_sign:.4f} ms")

# Keep last run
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
#    Pre-hash tag, clone state for each o_k
# ════════════════════════════════════════════
print(f"\n--- 3. Aggregation (K={K}, {RUNS} runs) ---")

# Warm up
for _ in range(WARMUP):
    th = build_tag_hash(all_w_star_bytes, all_mu_bytes, K)
    compute_coefficients(th, K)

agg_times = []
for run in range(RUNS):
    start = time.time()

    # Pre-hash tag (hash 200KB once)
    tag_hash = build_tag_hash(all_w_star_bytes, all_mu_bytes, K)

    # Coefficients (clone + 4 bytes each)
    coefficients = compute_coefficients(tag_hash, K)

    # Weighted aggregate (accumulate, mod once at end)
    # q^2 * K = (8.38e6)^2 * 50 = 3.5e15 < 9.2e18 (int64 max)
    sigma_agg = np.zeros(m, dtype=np.int64)
    c_agg = np.zeros(n, dtype=np.int64)
    w_agg = np.zeros(n, dtype=np.int64)

    for k in range(K):
        ok = coefficients[k]
        sigma_agg += ok * all_sigma_i[k]
        c_agg += ok * all_c_star[k]
        w_agg += ok * all_w_star[k]

    sigma_agg = sigma_agg % q
    c_agg = c_agg % q
    w_agg = w_agg % q

    # h
    h = H3(sigma_agg.tobytes() + w_agg.tobytes() + c_agg.tobytes())

    # ML-DSA sign submission
    submit_data = h + sigma_agg.tobytes()[:64] + str(time.time()).encode()
    mldsa_submit_sig = mldsa_signer.sign(submit_data)

    elapsed = (time.time() - start) * 1000
    agg_times.append(elapsed)

avg_agg = sum(agg_times) / RUNS
std_agg = np.std(agg_times)
print(f"  Aggregation total (K={K}): {avg_agg:.4f} +/- {std_agg:.4f} ms")

# ════════════════════════════════════════════
# 4. VERIFICATION (K patients) — O(K)
#    Pre-hash tag, per-record H1/H2 with SHAKE
# ════════════════════════════════════════════
print(f"\n--- 4. Verification (K={K}, {RUNS} runs) ---")

for _ in range(WARMUP):
    th = build_tag_hash(all_w_star_bytes, all_mu_bytes, K)
    compute_coefficients(th, K)
    A.dot(sigma_agg) % q

verify_times = []
for run in range(RUNS):
    start = time.time()

    # Once: ML-DSA verify
    mldsa_verifier.verify(submit_data, mldsa_submit_sig, mldsa_pk)

    # Pre-hash tag for coefficient recomputation
    tag_hash_v = build_tag_hash(all_w_star_bytes, all_mu_bytes, K)

    # Per-record: recompute mu, c*, o + accumulate
    c_agg_v = np.zeros(n, dtype=np.int64)
    w_agg_v = np.zeros(n, dtype=np.int64)

    for k in range(K):
        # Recompute mu_k
        mu_k = H1(all_Ci[k] + PIDu.tobytes() + all_TS[k].encode(), n)
        # Recompute c_k*
        c_star_k = H2(all_w_star_bytes[k] + mu_k.tobytes(), n)
        # Recompute o_k (from pre-hashed tag)
        hk = tag_hash_v.copy()
        hk.update(k.to_bytes(4, 'big'))
        ok = int.from_bytes(hk.digest()[:8], 'big') % q

        # Accumulate
        c_agg_v += ok * c_star_k
        w_agg_v += ok * all_w_star[k]

    c_agg_v = c_agg_v % q
    w_agg_v = w_agg_v % q

    # Once: A . sigma_agg
    A_sig = A.dot(sigma_agg) % q

    # Once: check equation
    cT = (c_agg_v * T) % q
    lhs = (A_sig - cT) % q

    # Norm check
    sigma_centered = np.where(sigma_agg > q // 2, sigma_agg - q, sigma_agg)
    norm_val = np.linalg.norm(sigma_centered)

    # h check
    h_check = H3(sigma_agg.tobytes() + w_agg.tobytes() + c_agg.tobytes())

    elapsed = (time.time() - start) * 1000
    verify_times.append(elapsed)

avg_verify = sum(verify_times) / RUNS
std_verify = np.std(verify_times)
print(f"  Verification total (K={K}): {avg_verify:.4f} +/- {std_verify:.4f} ms")

# ════════════════════════════════════════════
# SUMMARY
# ════════════════════════════════════════════
total = avg_keygen + avg_sign + avg_agg + avg_verify

print(f"\n{'='*60}")
print(f"COMPUTATIONAL COST SUMMARY (v3 fully optimized)")
print(f"{'='*60}")
print(f"{'Operation':<25} {'New (ms)':>10} {'Old (ms)':>10} {'Std':>10}")
print(f"{'-'*55}")
print(f"{'Key Generation':<25} {avg_keygen:>10.2f} {'0.75':>10} {std_keygen:>10.4f}")
print(f"{'Signing/Blinding':<25} {avg_sign:>10.2f} {'5.85':>10} {std_sign:>10.4f}")
print(f"{'Aggregation':<25} {avg_agg:>10.2f} {'0.44':>10} {std_agg:>10.4f}")
print(f"{'Verification':<25} {avg_verify:>10.2f} {'0.64':>10} {std_verify:>10.4f}")
print(f"{'-'*55}")
print(f"{'Total':<25} {total:>10.2f} {'7.68':>10}")
print(f"{'='*60}")
print()
print(f"Comparison:")
print(f"  PQ-ABS [12]:   26.80 ms")
print(f"  PQPP [14]:     78.50 ms")
print(f"  LCSBHS [13]:  218.30 ms")
print(f"  Proposed:     {total:>7.2f} ms")
if total < 26.8:
    print(f"  -> {26.8/total:.1f}x faster than PQ-ABS!")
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
    "runs": RUNS,
    "optimizations": "SHAKE-256 + pre-hashed tag + deferred mod",
    "old_values": {
        "keygen": 0.75, "sign_blind": 5.85,
        "aggregation": 0.44, "verification": 0.64, "total": 7.68
    }
}
with open("computation_cost_results_v3.json", "w") as f:
    json.dump(results, f, indent=2)
print(f"\nResults saved: computation_cost_results_v3.json")
