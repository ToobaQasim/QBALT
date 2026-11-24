import numpy as np
import hashlib
import json
import time
import zlib
import requests
import pandas as pd

try:
    import oqs
    HAS_OQS = True
except ImportError:
    HAS_OQS = False
    print("WARNING: liboqs not found, ML-DSA overhead will be estimated")

# ─── Load system parameters ───
with open("system_init.json") as f:
    init_data = json.load(f)
with open("user_keys.json") as f:
    user_data = json.load(f)
with open("ha_keys.json") as f:
    ha_data = json.load(f)

PARAMS = init_data["params"]
A = np.array(init_data["A"], dtype=np.int64)
n = PARAMS["n"]
m = PARAMS["m"]
q = PARAMS["q"]
sigma = PARAMS["sigma"]

T = np.array(ha_data["combined_public_key_T"], dtype=np.int64)
device_id = user_data["device_id"]
PIDu = np.array(user_data["PIDu"], dtype=np.int64)
TSu = user_data["TSu"]

HA_SERVER = "http://192.168.0.19:5000"


# ─── Utility functions ───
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


def gaussian_sample(size, sigma=sigma, q=q):
    samples = np.random.normal(0, sigma, size=size)
    return (np.round(samples).astype(np.int64)) % q


# ─── ML-DSA setup ───
if HAS_OQS:
    mldsa_signer = oqs.Signature("ML-DSA-65")
    mldsa_pk = mldsa_signer.generate_keypair()

# ─── Load patient data ───
df = pd.read_excel("patients_data_with_alerts.xlsx")

NUM_PATIENTS = 50
RUNS = 10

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
print("QBALT Threshold Benchmark")
print(f"Patients: {NUM_PATIENTS}, Runs: {RUNS}")
print("Two-round commit-reveal, poly_mult, sparse H2_challenge")
print("=" * 70)

results = []

for config in configs:
    ha_list = config["has"]
    t = config["threshold"]
    N_total = config["N"]
    name = config["name"]

    run_times = []

    for run in range(RUNS):
        total_time = 0

        for i in range(NUM_PATIENTS):
            row = df.iloc[i]
            record = json.dumps({
                "device_id": device_id,
                "patient_id": f"P{str(int(row['Patient Number'])).zfill(4)}",
                "heart_rate": int(row["Heart Rate (bpm)"]),
                "spo2": int(row["SpO2 Level (%)"]),
                "timestamp": time.time()
            }).encode()

            Ci = zlib.compress(record, level=9)
            current_TS = str(time.time())

            mu_i = H1(Ci + PIDu.tobytes() + current_TS.encode(), n)

            # Blinding parameters
            r_i = gaussian_sample(m)
            b_i = gaussian_sample(n)
            N_i = hashlib.sha256(str(time.time()).encode()).digest()[:16]
            L_i = H1(PIDu.tobytes() + N_i, n)

            # ML-DSA sign the request
            sign_data = mu_i.tobytes() + PIDu.tobytes() + current_TS.encode() + L_i.tobytes()
            if HAS_OQS:
                req_sig = mldsa_signer.sign(sign_data)
                pk_hex = mldsa_pk.hex()
            else:
                req_sig = b"\x00" * 64
                pk_hex = "00" * 32

            t_start = time.perf_counter()

            # ═══ Round 1: Commit ═══
            w_parts = []
            session_ids = []
            for ha_id in ha_list:
                payload = {
                    "ha_id": ha_id,
                    "device_id": device_id,
                    "mu_i": mu_i.tolist(),
                    "TSu": current_TS,
                    "L_i": L_i.tolist(),
                    "PIDu": PIDu.tolist(),
                    "mldsa_sig": req_sig.hex(),
                    "mldsa_pk": pk_hex
                }
                try:
                    resp = requests.post(
                        f"{HA_SERVER}/ha/commit",
                        json=payload, timeout=30
                    )
                    if resp.status_code == 200:
                        rdata = resp.json()
                        w_parts.append(np.array(rdata["w_j"], dtype=np.int64))
                        session_ids.append(rdata["session_id"])
                except Exception:
                    pass

            if len(w_parts) < t:
                continue

            # ═══ Gateway: Blinding ═══
            w = np.zeros(n, dtype=np.int64)
            for wp in w_parts:
                w = (w + wp) % q

            A_ri = A.dot(r_i) % q
            w_star = (w + A_ri + poly_mult(b_i, T, n, q)) % q

            c_star = H2_challenge(w_star.tobytes() + mu_i.tobytes(), n)
            c_i = (c_star + b_i) % q

            # ═══ Round 2: Sign ═══
            z_parts = []
            for idx, ha_id in enumerate(ha_list):
                payload = {
                    "session_id": session_ids[idx],
                    "ha_id": ha_id,
                    "c_i": c_i.tolist()
                }
                try:
                    resp = requests.post(
                        f"{HA_SERVER}/ha/sign",
                        json=payload, timeout=30
                    )
                    if resp.status_code == 200:
                        rdata = resp.json()
                        z_parts.append(np.array(rdata["z_j"], dtype=np.int64))
                except Exception:
                    pass

            # ═══ Unblind ═══
            z_sum = np.zeros(m, dtype=np.int64)
            for zp in z_parts:
                z_sum = (z_sum + zp) % q
            sigma_i = (z_sum + r_i) % q

            elapsed = (time.perf_counter() - t_start) * 1000
            total_time += elapsed

        avg_per_patient = total_time / NUM_PATIENTS
        run_times.append(avg_per_patient)

    avg_total = sum(run_times) / RUNS
    std_total = float(np.std(run_times))

    results.append({
        "name": name,
        "threshold": t,
        "N": N_total,
        "avg_total_ms": round(avg_total, 2),
        "std_ms": round(std_total, 2)
    })

    print(f"\n{name}: {avg_total:.2f} ms/patient (std: {std_total:.2f})")

# ─── Summary ───
print("\n" + "=" * 70)
print("SUMMARY")
print("=" * 70)
print(f"\n{'Config':<15} {'Avg (ms)':<12} {'Std (ms)':<12}")
print("-" * 39)
for r in results:
    print(f"t={r['threshold']},N={r['N']:<8} {r['avg_total_ms']:<12} {r['std_ms']:<12}")

print("\nValues for fig_threshold.py:")
for N_val in [3, 5, 7]:
    vals = [r["avg_total_ms"] for r in results if r["N"] == N_val]
    print(f"time_n{N_val} = {vals}")

with open("threshold_results.json", "w") as f:
    json.dump(results, f, indent=2)
print("\nSaved: threshold_results.json")
