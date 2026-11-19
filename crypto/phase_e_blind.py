import numpy as np
import hashlib
import json
import time
import requests
import pandas as pd
import zlib
import oqs
import os

print("=" * 60)
print("Phase e: Data Collection and Blind Request Generation")
print("  (Updated: challenge blinding + ML-DSA + linkability)")
print("=" * 60)

# ─────────────────────────────────────────
# Load system parameters and keys
# ─────────────────────────────────────────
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
sigma = PARAMS["sigma"]

device_id = user_data["device_id"]
PIDu = np.array(user_data["PIDu"], dtype=np.int64)
TSu = user_data["TSu"]

# Combined public key T from HA keygen
T = np.array(ha_data["combined_public_key_T"], dtype=np.int64)

HA_SERVER = "http://192.168.0.19:5000"
HA_IDS = ["HA1", "HA2", "HA3"]
THRESHOLD = 2
NUM_PATIENTS = 1000

print(f"Device ID     : {device_id}")
print(f"HA Server     : {HA_SERVER}")
print(f"Threshold     : {THRESHOLD} out of {len(HA_IDS)}")

# ─────────────────────────────────────────
# Hash functions
# ─────────────────────────────────────────
def H1(data: bytes, size: int, q: int = q):
    """Hash to vector of given size mod q"""
    result = []
    for i in range(size):
        h = hashlib.sha256(data + i.to_bytes(4, 'big')).digest()
        val = int.from_bytes(h[:8], 'big') % q
        result.append(val)
    return np.array(result, dtype=np.int64)

def H2(data: bytes, size: int, q: int = q):
    """Hash to challenge vector of given size mod q"""
    result = []
    for i in range(size):
        h = hashlib.sha256(b"H2:" + data + i.to_bytes(4, 'big')).digest()
        val = int.from_bytes(h[:8], 'big') % q
        result.append(val)
    return np.array(result, dtype=np.int64)

def gaussian_sample(size, sigma=sigma, q=q):
    samples = np.random.normal(0, sigma, size=size)
    samples = np.round(samples).astype(np.int64)
    samples = samples % q
    return samples

# ─────────────────────────────────────────
# ML-DSA-65 for request authentication
# Gateway signs each request so HAs can verify
# the request came from a legitimate device
# ─────────────────────────────────────────
print(f"\nInitializing ML-DSA-65 for request signing...")

# Load device's ML-DSA keys (generated in registration phase)
with open("device_keys.json", "r") as f:
    device_keys = json.load(f)
mldsa = oqs.Signature("ML-DSA-65", secret_key=bytes.fromhex(device_keys["secret_key"]))

mldsa_pk = bytes.fromhex(device_keys["public_key"])
print(f"ML-DSA-65 keys loaded")

# ─────────────────────────────────────────
# Load patient dataset
# ─────────────────────────────────────────
print(f"\nLoading patient dataset...")
df = pd.read_excel("patients_data_with_alerts.xlsx")
print(f"Total records : {len(df)}")
print(f"Processing    : {NUM_PATIENTS} patients")

all_results = []
blinding_secrets = []  # save r_i, b_i for unblinding in phase_g

# timing totals
t_compress_total = 0
t_digest_total = 0
t_blind_total = 0
t_mldsa_sign_total = 0
t_ha_total = 0

for i in range(NUM_PATIENTS):
    row = df.iloc[i]
    patient_id = f"P{str(int(row['Patient Number'])).zfill(4)}"

    # ─── Step 1: Build record ───
    record = {
        "device_id": device_id,
        "patient_id": patient_id,
        "heart_rate": int(row["Heart Rate (bpm)"]),
        "spo2": int(row["SpO2 Level (%)"]),
        "systolic_bp": int(row["Systolic Blood Pressure (mmHg)"]),
        "diastolic_bp": int(row["Diastolic Blood Pressure (mmHg)"]),
        "temperature": float(row["Body Temperature (°C)"]),
        "timestamp": time.time()
    }

    # ─── Step 2: Compress record ───
    t0 = time.time()
    m_raw = json.dumps(record).encode()
    Ci = zlib.compress(m_raw, level=9)
    t_compress_total += (time.time() - t0) * 1000

    # ─── Step 3: Message digest ───
    # mu_i = H1(C_i || PID || TS)
    t0 = time.time()
    current_TS = time.time()
    digest_input = Ci + PIDu.tobytes() + str(current_TS).encode()
    mu_i = H1(digest_input, n)
    t_digest_total += (time.time() - t0) * 1000

    # ─── Step 4: Generate blinding values ───
    # r_i: blinding vector (Gaussian, size m) — used for commitment blinding
    # b_i: challenge blinding scalar (random mod q)
    # N_i: nonce for linkability
    # L_i = H1(PID || N_i) — linkability parameter for replay prevention
    t0 = time.time()
    r_i = gaussian_sample(m)
    b_i = int(np.random.randint(1, q))
    N_i = os.urandom(16)
    L_i = H1(PIDu.tobytes() + N_i, n)
    t_blind_total += (time.time() - t0) * 1000

    # ─── Step 5: ML-DSA sign the request ───
    # Sign (mu_i || PID || TS || L_i) so HAs can verify
    # this request came from an authenticated device
    t0 = time.time()
    sign_data = mu_i.tobytes() + PIDu.tobytes() + str(current_TS).encode() + L_i.tobytes()
    mldsa_sig = mldsa.sign(sign_data)
    t_mldsa_sign_total += (time.time() - t0) * 1000

    # ─── Step 6: Send to HAs (commitment + signing) ───
    # Two-step protocol with each HA:
    #   Step A: Send request → HA returns commitment w_j
    #   Step B: Send blinded challenge → HA returns partial sig z_j
    # In our simulation both steps happen in one HTTP call
    partial_results = []
    t_ha_start = time.time()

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
            # Blinding info for the HA to compute blinded commitment
            "r_i": r_i.tolist(),
            "b_i": b_i,
        }
        try:
            response = requests.post(
                f"{HA_SERVER}/ha/sign",
                json=payload,
                timeout=30
            )
            if response.status_code == 200:
                result = response.json()
                partial_results.append({
                    "ha_id": ha_id,
                    "z_j": result["z_j"],      # partial signature
                    "w_j": result["w_j"],       # individual commitment
                })
        except Exception as e:
            print(f"{ha_id} error: {e}")

    t_ha_total += (time.time() - t_ha_start) * 1000

    # ─── Step 7: Check threshold ───
    if len(partial_results) < THRESHOLD:
        print(f"Patient {patient_id} X threshold not met")
        continue

    # ─── Step 8: Combine HA responses ───
    # w = sum(w_j) mod q  (pairwise masks cancel)
    # z = sum(z_j) mod q  (pairwise masks cancel)
    w = np.zeros(n, dtype=np.int64)
    z = np.zeros(m, dtype=np.int64)
    for pr in partial_results[:THRESHOLD]:
        w_j = np.array(pr["w_j"], dtype=np.int64)
        z_j = np.array(pr["z_j"], dtype=np.int64)
        w = (w + w_j) % q
        z = (z + z_j) % q

    # ─── Step 9: Compute blinded commitment and challenge ───
    # w_i* = w + A . r_i + b_i . T  mod q
    A_ri = A.dot(r_i) % q
    w_star = (w + A_ri + b_i * T) % q

    # c_i* = H2(w_i* || mu_i) — challenge on blinded commitment
    c_star_input = w_star.tobytes() + mu_i.tobytes()
    c_star = H2(c_star_input, n)

    # c_i = c_i* + b_i  mod q — blinded challenge (scalar addition)
    c_i = (c_star + b_i) % q

    # ─── Step 10: Unblind signature ───
    # sigma_i = z + r_i  mod q
    sigma_i = (z + r_i) % q

    # Save blinding secrets for verification later
    blinding_secrets.append({
        "patient_id": patient_id,
        "r_i": r_i.tolist(),
        "b_i": b_i,
        "N_i": N_i.hex()
    })

    all_results.append({
        "patient_id": patient_id,
        "sigma_i": sigma_i.tolist(),      # unblinded signature
        "w_star": w_star.tolist(),         # blinded commitment w_i*
        "c_star": c_star.tolist(),         # challenge c_i*
        "c_i": c_i.tolist(),              # blinded challenge
        "mu_i": mu_i.tolist(),            # message digest
        "L_i": L_i.tolist(),             # linkability parameter
        "Ci_hex": Ci.hex(),               # compressed patient data
        "TSu": current_TS,
    })

    if (i + 1) % 100 == 0 or i == 0:
        print(f"Patient {patient_id} OK ({i+1}/{NUM_PATIENTS})")

# ─────────────────────────────────────────
# Save results
# ─────────────────────────────────────────
with open("phase_e_results.json", "w") as f:
    json.dump(all_results, f)

with open("blinding_secrets.json", "w") as f:
    json.dump(blinding_secrets, f)

n_success = len(all_results)

print(f"\n{'='*60}")
print(f"RESULTS - {NUM_PATIENTS} patients")
print(f"{'='*60}")
print(f"Successful             : {n_success}/{NUM_PATIENTS}")
print()
print(f"{'Operation':<35} {'Avg Time':>12}")
print(f"{'-'*50}")
print(f"{'Compression (zlib)':<35} {t_compress_total/n_success:>10.4f} ms")
print(f"{'Message digest H1':<35} {t_digest_total/n_success:>10.4f} ms")
print(f"{'Blinding (r_i, b_i, L_i)':<35} {t_blind_total/n_success:>10.4f} ms")
print(f"{'ML-DSA-65 sign (request auth)':<35} {t_mldsa_sign_total/n_success:>10.4f} ms")
print(f"{'HA signing ({len(HA_IDS)} HAs, network)':<35} {t_ha_total/n_success:>10.4f} ms")

total_avg = (
    t_compress_total + t_digest_total +
    t_blind_total + t_mldsa_sign_total +
    t_ha_total
) / n_success

print(f"{'-'*50}")
print(f"{'Total per patient':<35} {total_avg:>10.4f} ms")
print(f"{'Total '+str(NUM_PATIENTS)+' patients':<35} {total_avg*n_success:>10.4f} ms")
print(f"\nResults saved: phase_e_results.json")
print(f"Blinding secrets saved: blinding_secrets.json")
