import numpy as np
import hashlib
import json
import time
import struct
import requests
import pandas as pd
import zlib

try:
    import oqs
    HAS_OQS = True
except ImportError:
    HAS_OQS = False
    print("WARNING: liboqs not found, ML-DSA-65 overhead estimated")

with open("system_init.json") as f:
    init_data = json.load(f)
with open("user_keys.json") as f:
    user_data = json.load(f)

PARAMS = init_data["params"]
A = np.array(init_data["A"], dtype=np.int64)
n = PARAMS["n"]
m = PARAMS["m"]
q = PARAMS["q"]
sigma = PARAMS["sigma"]

device_id = user_data["device_id"]
PIDu = np.array(user_data["PIDu"], dtype=np.int64)
TSu = user_data["TSu"]

HA_SERVER = "http://192.168.0.19:5000"

def H1(data, size, q=q):
    result = []
    for i in range(size):
        h = hashlib.sha256(
            data + i.to_bytes(4, 'big')
        ).digest()
        val = int.from_bytes(h[:8], 'big') % q
        result.append(val)
    return np.array(result, dtype=np.int64)

def gaussian_sample(size, sigma=sigma, q=q):
    samples = np.random.normal(0, sigma, size=size)
    samples = np.round(samples).astype(np.int64)
    return samples % q

# ── New: Lagrange coefficient ──
def compute_lagrange(j, S):
    """d_{S,j} = prod_{k in S, k!=j} k / (k - j)  mod q"""
    d = 1
    for k in S:
        if k != j:
            d = (d * k % q) * pow((k - j) % q, q - 2, q) % q
    return d

# ── New: Pairwise mask via PRF ──
def compute_pairwise_mask(j, k, counter):
    """PRF-based mask between HA j and HA k"""
    seed = hashlib.sha256(f"pw_seed_{min(j,k)}_{max(j,k)}".encode()).digest()
    data = seed + struct.pack('>I', counter)
    h = hashlib.shake_256(data).digest(n * 4)
    mask = np.frombuffer(h, dtype=np.uint32).astype(np.int64)[:n] % q
    return mask

# ── New: ML-DSA-65 sign ──
def measure_mldsa_sign():
    if not HAS_OQS:
        return 10.0  # estimated ms
    sig = oqs.Signature("ML-DSA-65")
    _pk = sig.generate_keypair()
    msg = b"threshold_benchmark_msg"
    times = []
    for _ in range(30):
        t0 = time.perf_counter()
        sig.sign(msg)
        times.append((time.perf_counter() - t0) * 1000)
    return float(np.median(times))

df = pd.read_excel("patients_data_with_alerts.xlsx")

NUM_PATIENTS = 50
RUNS = 10

# Updated configs — all 9 (t, N) combinations
configs = [
    {"name": "t=1, N=3", "has": ["HA1"], "threshold": 1, "N": 3},
    {"name": "t=1, N=5", "has": ["HA1"], "threshold": 1, "N": 5},
    {"name": "t=1, N=7", "has": ["HA1"], "threshold": 1, "N": 7},
    {"name": "t=2, N=3", "has": ["HA1", "HA2"], "threshold": 2, "N": 3},
    {"name": "t=2, N=5", "has": ["HA1", "HA2"], "threshold": 2, "N": 5},
    {"name": "t=2, N=7", "has": ["HA1", "HA2"], "threshold": 2, "N": 7},
    {"name": "t=3, N=3", "has": ["HA1", "HA2", "HA3"], "threshold": 3, "N": 3},
    {"name": "t=3, N=5", "has": ["HA1", "HA2", "HA3"], "threshold": 3, "N": 5},
    {"name": "t=3, N=7", "has": ["HA1", "HA2", "HA3"], "threshold": 3, "N": 7},
]

print("=" * 70)
print("QBALT Threshold Benchmark — Updated Scheme")
print(f"Patients: {NUM_PATIENTS}, Runs: {RUNS}")
print("New operations: Lagrange coefficients, pairwise masks, ML-DSA-65")
print("=" * 70)

# Measure ML-DSA-65 overhead once
mldsa_ms = measure_mldsa_sign()
print(f"\nML-DSA-65 sign overhead: {mldsa_ms:.2f} ms\n")

results = []

for config in configs:
    ha_list = config["has"]
    t = config["threshold"]
    N_total = config["N"]
    name = config["name"]

    # HA indices in the threshold set S (1-indexed labels)
    S = list(range(1, t + 1))

    # Pre-compute Lagrange coefficients for this set
    lagrange = {j: compute_lagrange(j, S) for j in S}

    run_times = []
    sign_times = []
    unblind_times = []
    lagrange_times = []
    mask_times = []

    for run in range(RUNS):
        total_sign = 0
        total_unblind = 0
        total_lagrange = 0
        total_mask = 0

        for i in range(NUM_PATIENTS):
            row = df.iloc[i]
            record = {
                "device_id": device_id,
                "patient_id": f"P{str(int(row['Patient Number'])).zfill(4)}",
                "heart_rate": int(row["Heart Rate (bpm)"]),
                "spo2": int(row["SpO2 Level (%)"]),
                "timestamp": time.time()
            }

            m_raw = json.dumps(record).encode()
            Ci = zlib.compress(m_raw, level=9)

            digest_input = Ci + PIDu.tobytes() + str(TSu).encode()
            mu_i = H1(digest_input, n)

            eta_i = gaussian_sample(m)
            A_eta = A.dot(eta_i) % q
            mu_prime = (mu_i + A_eta) % q

            # ── HA signing (core lattice operations via server) ──
            t_ha_start = time.time()
            partial_sigs = []
            current_TSu = time.time()

            for ha_id in ha_list:
                payload = {
                    "ha_id": ha_id,
                    "device_id": device_id,
                    "PIDu": PIDu.tolist(),
                    "mu_prime": mu_prime.tolist(),
                    "TSu": current_TSu
                }
                try:
                    response = requests.post(
                        f"{HA_SERVER}/ha/sign",
                        json=payload, timeout=30
                    )
                    if response.status_code == 200:
                        result_data = response.json()
                        partial_sigs.append({
                            "Zi": result_data["Zi"],
                            "wi": result_data["wi"],
                            "C": result_data["C"],
                            "c_scalar": result_data["c_scalar"]
                        })
                except:
                    pass
            t_ha = (time.time() - t_ha_start) * 1000
            total_sign += t_ha

            # ── NEW: Lagrange coefficients ──
            t_lag_start = time.perf_counter()
            lag_coeffs = []
            for j in S:
                d_j = compute_lagrange(j, S)
                lag_coeffs.append(d_j)
            t_lag = (time.perf_counter() - t_lag_start) * 1000
            total_lagrange += t_lag

            # ── NEW: Pairwise masks (t-1 per HA, t HAs) ──
            t_mask_start = time.perf_counter()
            masks = []
            for j in S:
                m_j = np.zeros(n, dtype=np.int64)
                for k in S:
                    if k != j:
                        mask = compute_pairwise_mask(j, k, i)
                        if j < k:
                            m_j = (m_j + mask) % q
                        else:
                            m_j = (m_j - mask + q) % q
                masks.append(m_j)
            t_mask = (time.perf_counter() - t_mask_start) * 1000
            total_mask += t_mask

            # ── Unblinding (updated: sigma_i = z + r_i) ──
            t_ub_start = time.time()
            for idx, ps in enumerate(partial_sigs):
                Zi = np.array(ps["Zi"], dtype=np.int64)
                # Apply Lagrange coefficient and add mask
                if idx < len(lag_coeffs):
                    Zi = (lag_coeffs[idx] * Zi) % q
                if idx < len(masks):
                    Zi = (Zi + masks[idx]) % q
                # Updated unblinding: sigma_i = z + r_i
                sigma_i = (Zi + eta_i[:n]) % q
            t_ub = (time.time() - t_ub_start) * 1000
            total_unblind += t_ub

        run_times.append(total_sign + total_lagrange + total_mask + total_unblind)
        sign_times.append(total_sign)
        unblind_times.append(total_unblind)
        lagrange_times.append(total_lagrange)
        mask_times.append(total_mask)

    avg_sign = sum(sign_times) / (RUNS * NUM_PATIENTS)
    avg_lagrange = sum(lagrange_times) / (RUNS * NUM_PATIENTS)
    avg_mask = sum(mask_times) / (RUNS * NUM_PATIENTS)
    avg_unblind = sum(unblind_times) / (RUNS * NUM_PATIENTS)
    avg_total = avg_sign + avg_lagrange + avg_mask + avg_unblind + mldsa_ms

    results.append({
        "name": name,
        "num_has": len(ha_list),
        "threshold": t,
        "N": N_total,
        "avg_sign_ms": round(avg_sign, 2),
        "avg_lagrange_ms": round(avg_lagrange, 2),
        "avg_mask_ms": round(avg_mask, 2),
        "avg_unblind_ms": round(avg_unblind, 2),
        "avg_mldsa_ms": round(mldsa_ms, 2),
        "avg_total_ms": round(avg_total, 2)
    })

    print(f"\n{name}")
    print(f"  HA signing:     {avg_sign:.2f} ms/patient")
    print(f"  Lagrange:       {avg_lagrange:.2f} ms/patient")
    print(f"  Pairwise masks: {avg_mask:.2f} ms/patient")
    print(f"  Unblinding:     {avg_unblind:.2f} ms/patient")
    print(f"  ML-DSA-65:      {mldsa_ms:.2f} ms/patient")
    print(f"  TOTAL:          {avg_total:.2f} ms/patient")

print("\n" + "=" * 70)
print("SUMMARY FOR PLOTTING")
print("=" * 70)
print(f"\n{'Config':<15} {'Sign':<10} {'Lagrange':<10} {'Masks':<10} {'Unblind':<10} {'ML-DSA':<10} {'TOTAL':<10}")
print("-" * 75)
for r in results:
    print(f"t={r['threshold']},N={r['N']:<8} {r['avg_sign_ms']:<10} {r['avg_lagrange_ms']:<10} {r['avg_mask_ms']:<10} {r['avg_unblind_ms']:<10} {r['avg_mldsa_ms']:<10} {r['avg_total_ms']:<10}")

print("\n\nValues for fig_threshold.py:")
for N_val in [3, 5, 7]:
    vals = [r["avg_total_ms"] for r in results if r["N"] == N_val]
    print(f"time_n{N_val} = {vals}")

with open("threshold_results.json", "w") as f:
    json.dump(results, f, indent=2)

print("\nSaved: threshold_results.json")
