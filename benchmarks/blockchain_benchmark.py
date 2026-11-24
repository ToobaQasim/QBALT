import numpy as np
import hashlib
import json
import time
import requests
import pandas as pd
import zlib
import oqs
import os

print("=" * 65)
print("Complete Blockchain Benchmark (Updated Scheme)")
print("Transaction Latency + Read Latency")
print("=" * 65)

# ─────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────
BLOCKCHAIN_URL = "http://192.168.0.19:3000"
HA_SERVER = "http://192.168.0.19:5000"
HA_IDS = ["HA1", "HA2", "HA3"]
THRESHOLD = 2
RUNS = 20

PATIENT_COUNTS = [20, 40, 60, 80, 100]

# ─────────────────────────────────────────
# Load system parameters, keys, and ML-DSA
# ─────────────────────────────────────────
with open("system_init.json") as f:
    init_data = json.load(f)

with open("user_keys.json") as f:
    user_data = json.load(f)

with open("ha_keys.json") as f:
    ha_data = json.load(f)

with open("device_keys.json") as f:
    device_keys = json.load(f)

PARAMS = init_data["params"]
A = np.array(init_data["A"], dtype=np.int64)
n = PARAMS["n"]
m = PARAMS["m"]
q = PARAMS["q"]
sigma = PARAMS["sigma"]

device_id = user_data["device_id"]
PIDu = np.array(user_data["PIDu"], dtype=np.int64)
TSu = user_data["TSu"]

# Combined public key T (from HA keygen with Lagrange coefficients)
T = np.array(ha_data["combined_public_key_T"], dtype=np.int64)

# ML-DSA-65 for request signing and submission signing
mldsa = oqs.Signature("ML-DSA-65", secret_key=bytes.fromhex(device_keys["secret_key"]))
mldsa_pk = bytes.fromhex(device_keys["public_key"])

print(f"Device ID     : {device_id}")
print(f"Blockchain    : {BLOCKCHAIN_URL}")
print(f"HA Server     : {HA_SERVER}")
print(f"Patient counts: {PATIENT_COUNTS}")
print(f"Runs per count: {RUNS}")
print(f"ML-DSA-65     : loaded")
print(f"Combined T    : loaded")

# ─────────────────────────────────────────
# Hash and sampling functions
# ─────────────────────────────────────────
def H1(data: bytes, size: int, q: int = q):
    result = []
    for i in range(size):
        h = hashlib.sha256(data + i.to_bytes(4, 'big')).digest()
        val = int.from_bytes(h[:8], 'big') % q
        result.append(val)
    return np.array(result, dtype=np.int64)

def H2(data: bytes, size: int, q: int = q):
    result = []
    for i in range(size):
        h = hashlib.sha256(b"H2:" + data + i.to_bytes(4, 'big')).digest()
        val = int.from_bytes(h[:8], 'big') % q
        result.append(val)
    return np.array(result, dtype=np.int64)

def H3(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def gaussian_sample(size, sigma=sigma, q=q):
    samples = np.random.normal(0, sigma, size=size)
    samples = np.round(samples).astype(np.int64)
    return samples % q

# ─────────────────────────────────────────
# Load dataset
# ─────────────────────────────────────────
print(f"\nLoading dataset...")
df = pd.read_excel("patients_data_with_alerts.xlsx")
print(f"Records loaded: {len(df)}")

# ─────────────────────────────────────────
# Full pipeline for N patients (updated scheme)
# Includes: compress, digest, blinding (r_i, b_i, L_i),
#   ML-DSA sign request, HA signing, combine HA responses,
#   blinded commitment w_i*, challenge c_i*, unblinding sigma_i = z + r_i,
#   tagged H2 aggregation coefficients, aggregate signature,
#   ML-DSA sign submission, blockchain submit, read back
# ─────────────────────────────────────────
def run_pipeline(num_patients, run_num):
    patient_records = []

    # ── Phase E: Per-patient blinding + HA signing ──
    for i in range(num_patients):
        row = df.iloc[i]
        record = {
            "device_id": device_id,
            "patient_id": f"P{str(int(row['Patient Number'])).zfill(4)}",
            "heart_rate": int(row["Heart Rate (bpm)"]),
            "spo2": int(row["SpO2 Level (%)"]),
            "systolic_bp": int(row["Systolic Blood Pressure (mmHg)"]),
            "diastolic_bp": int(row["Diastolic Blood Pressure (mmHg)"]),
            "temperature": float(row["Body Temperature (°C)"]),
            "timestamp": time.time()
        }

        # Compress
        m_raw = json.dumps(record).encode()
        Ci = zlib.compress(m_raw, level=9)

        # Message digest: mu_i = H1(C_i || PID || TS)
        current_TS = time.time()
        digest_input = Ci + PIDu.tobytes() + str(current_TS).encode()
        mu_i = H1(digest_input, n)

        # Blinding values: r_i (vector), b_i (scalar), L_i (linkability)
        r_i = gaussian_sample(m)
        b_i = int(np.random.randint(1, q))
        N_i = os.urandom(16)
        L_i = H1(PIDu.tobytes() + N_i, n)

        # ML-DSA sign request (device authentication)
        sign_data = mu_i.tobytes() + PIDu.tobytes() + str(current_TS).encode() + L_i.tobytes()
        mldsa_sig = mldsa.sign(sign_data)

        # ═══ Round 1: Commit ═══
        # Gateway sends request metadata to each HA (no r_i, b_i)
        commit_results = []
        session_ids = []
        for ha_id in HA_IDS:
            payload = {
                "ha_id": ha_id,
                "device_id": device_id,
                "PIDu": PIDu.tolist(),
                "mu_i": mu_i.tolist(),
                "TSu": current_TS,
                "L_i": L_i.tolist(),
                "mldsa_sig": mldsa_sig.hex(),
                "mldsa_pk": mldsa_pk.hex(),
            }
            try:
                response = requests.post(
                    f"{HA_SERVER}/ha/commit", json=payload, timeout=30
                )
                if response.status_code == 200:
                    rdata = response.json()
                    commit_results.append(np.array(rdata["w_j"], dtype=np.int64))
                    session_ids.append(rdata["session_id"])
            except:
                pass

        if len(commit_results) < THRESHOLD:
            continue

        # Combine HA commitments (pairwise masks cancel)
        w = np.zeros(n, dtype=np.int64)
        for w_j in commit_results[:THRESHOLD]:
            w = (w + w_j) % q

        # Blinded commitment: w_i* = w + A.r_i + b_i.T (scalar b_i)
        A_ri = A.dot(r_i) % q
        w_star = (w + A_ri + b_i * T) % q

        # Challenge: c_i* = H2(w_i* || mu_i) — full vector mod q
        c_star = H2(w_star.tobytes() + mu_i.tobytes(), n)

        # Blinded challenge: c_i = c* + b_i (scalar broadcast)
        c_i = (c_star + b_i) % q

        # ═══ Round 2: Sign ═══
        z_parts = []
        for idx in range(min(THRESHOLD, len(session_ids))):
            ha_id = HA_IDS[idx]
            payload = {
                "session_id": session_ids[idx],
                "ha_id": ha_id,
                "c_i": c_i.tolist()
            }
            try:
                response = requests.post(
                    f"{HA_SERVER}/ha/sign", json=payload, timeout=30
                )
                if response.status_code == 200:
                    rdata = response.json()
                    z_parts.append(np.array(rdata["z_j"], dtype=np.int64))
            except:
                pass

        if len(z_parts) < THRESHOLD:
            continue

        # Combine partial signatures (pairwise masks cancel)
        z = np.zeros(m, dtype=np.int64)
        for z_j in z_parts:
            z = (z + z_j) % q

        # Unblind: sigma_i = z + r_i
        sigma_i = (z + r_i) % q

        patient_records.append({
            "patient_id": record["patient_id"],
            "sigma_i": sigma_i,
            "w_star": w_star,
            "c_star": c_star,
            "mu_i": mu_i,
            "L_i": L_i,
            "Ci_hex": Ci.hex(),
            "TSu": current_TS,
        })

    if not patient_records:
        return None, None

    K = len(patient_records)

    # ── Phase G: Tagged H2 aggregation ──
    # Build shared tag for rogue-key prevention
    tag_parts = b"agg"
    for rec in patient_records:
        tag_parts += rec["w_star"].tobytes() + rec["mu_i"].tobytes()

    # Compute coefficients: o_k = H3("agg" || all w_k*, mu_k || k)
    coefficients = []
    for k in range(K):
        ok_hash = H3(tag_parts + k.to_bytes(4, 'big'))
        ok = int.from_bytes(ok_hash[:8], 'big') % q
        coefficients.append(ok)

    # Aggregate: sigma_agg = sum(o_k . sigma_k), c_agg, w_agg
    sigma_agg = np.zeros(m, dtype=np.int64)
    c_agg = np.zeros(n, dtype=np.int64)
    w_agg = np.zeros(n, dtype=np.int64)
    per_record = []

    for k, rec in enumerate(patient_records):
        ok = coefficients[k]
        sigma_agg = (sigma_agg + ok * rec["sigma_i"]) % q
        c_agg = (c_agg + ok * rec["c_star"]) % q
        w_agg = (w_agg + ok * rec["w_star"]) % q
        per_record.append({
            "patient_id": rec["patient_id"],
            "w_star": rec["w_star"].tolist(),
            "c_star": rec["c_star"].tolist(),
            "Ci_hex": rec["Ci_hex"],
            "TSu": rec["TSu"],
            "L_i": rec["L_i"].tolist(),
        })

    # Transaction hash
    h_input = sigma_agg.tobytes() + w_agg.tobytes() + c_agg.tobytes()
    h = H3(h_input).hex()
    h = h[:32] + f"_r{run_num}_n{K}"

    # ML-DSA sign submission (device signs the aggregate)
    submit_sign_data = bytes.fromhex(h[:32]) + sigma_agg.tobytes()[:64] + str(time.time()).encode()
    mldsa_submit_sig = mldsa.sign(submit_sign_data)

    # Build transaction matching chaincode fields
    transaction = {
        "h": h,
        "sigma_agg": sigma_agg.tolist(),
        "c_agg": c_agg.tolist(),
        "w_agg": w_agg.tolist(),
        "per_record": per_record,
        "device_id": device_id,
        "num_patients": K,
        "timestamp": time.time(),
        "mldsa_sig": mldsa_submit_sig.hex(),
    }

    # ── Measure transaction latency ──
    t_start = time.time()
    try:
        response = requests.post(
            f"{BLOCKCHAIN_URL}/transaction/submit",
            json=transaction,
            timeout=60
        )
        tx_latency = (time.time() - t_start) * 1000
        result = response.json()
        if not result.get("success"):
            print(f"  TX failed: {result.get('message', '')[:50]}")
            return None, None
    except Exception as e:
        print(f"  TX error: {e}")
        return None, None

    # ── Measure read latency ──
    time.sleep(0.5)
    t_start = time.time()
    try:
        response = requests.get(
            f"{BLOCKCHAIN_URL}/transaction/{h}",
            timeout=30
        )
        read_latency = (time.time() - t_start) * 1000
    except:
        read_latency = None

    return tx_latency, read_latency

# ─────────────────────────────────────────
# Run benchmarks
# ─────────────────────────────────────────
print(f"\n{'='*65}")
print("Starting benchmarks...")
print(f"{'='*65}\n")

final_results = {}

for num_patients in PATIENT_COUNTS:
    print(f"\n--- {num_patients} patients ---")
    tx_latencies = []
    read_latencies = []

    for run in range(1, RUNS + 1):
        print(f"  Run {run}/{RUNS}...", end=" ", flush=True)
        tx_lat, read_lat = run_pipeline(num_patients, run)

        if tx_lat is not None:
            tx_latencies.append(tx_lat)
            if read_lat is not None:
                read_latencies.append(read_lat)
            print(f"TX={tx_lat:.0f}ms  Read={read_lat:.0f}ms" if read_lat else f"TX={tx_lat:.0f}ms")
        else:
            print("FAILED")

    if tx_latencies:
        avg_tx = sum(tx_latencies) / len(tx_latencies)
        avg_read = sum(read_latencies) / len(read_latencies) if read_latencies else 0
        final_results[num_patients] = {
            "tx_latency_ms": round(avg_tx, 2),
            "tx_latency_s": round(avg_tx / 1000, 4),
            "read_latency_ms": round(avg_read, 2),
            "read_latency_s": round(avg_read / 1000, 4),
            "runs": len(tx_latencies)
        }
        print(f"  AVG TX: {avg_tx:.0f}ms ({avg_tx/1000:.3f}s)")
        print(f"  AVG Read: {avg_read:.0f}ms ({avg_read/1000:.3f}s)")

# ─────────────────────────────────────────
# Print final results table
# ─────────────────────────────────────────
print(f"\n{'='*65}")
print("FINAL RESULTS")
print(f"{'='*65}")
print(f"\n{'Patients':<12} {'TX Latency (s)':>16} {'Read Latency (s)':>18}")
print("-" * 48)

for n_p in PATIENT_COUNTS:
    if n_p in final_results:
        r = final_results[n_p]
        print(f"{n_p:<12} {r['tx_latency_s']:>16.4f} {r['read_latency_s']:>18.4f}")

with open("blockchain_benchmark_results.json", "w") as f:
    json.dump(final_results, f, indent=2)

print(f"\nResults saved: blockchain_benchmark_results.json")
