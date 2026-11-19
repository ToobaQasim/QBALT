import oqs
import json
import time
import hashlib
import zlib
import lzma
import os
import pandas as pd

print("=" * 65)
print("Phase 2: Data Preparation Pipeline")
print("=" * 65)

with open("device_keys.json", "r") as f:
    device_info = json.load(f)

device_id = device_info["device_id"]
pk_user = bytes.fromhex(device_info["public_key"])
sk_user = bytes.fromhex(device_info["secret_key"])

print(f"\nDevice ID    : {device_id}")
print(f"Keys loaded  : OK")

print(f"\nLoading dataset...")
df = pd.read_excel("patients_data_with_alerts.xlsx")
print(f"Total records: {len(df)}")

def delta_encode(data_dict):
    base = 100
    encoded = data_dict.copy()
    encoded["_base"] = base
    for field in ["heart_rate", "spo2", "systolic_bp",
                  "diastolic_bp", "temperature"]:
        if field in encoded:
            encoded[field] = round(encoded[field] - base, 4)
    return encoded

NUM_PATIENTS = 5000

print(f"\nProcessing {NUM_PATIENTS} patients...\n")
print("-" * 65)

results = []
all_outputs = []
all_secrets = []

totals = {
    "zlib": 0, "delta": 0, "lzma": 0,
    "hash": 0, "blind": 0, "sign": 0,
    "raw": 0, "sz_zlib": 0,
    "sz_delta": 0, "sz_lzma": 0
}

for i in range(NUM_PATIENTS):
    row = df.iloc[i]

    record = {
        "device_id": device_id,
        "patient_id": f"P{str(int(row['Patient Number'])).zfill(4)}",
        "heart_rate": int(row["Heart Rate (bpm)"]),
        "spo2": int(row["SpO2 Level (%)"]),
        "systolic_bp": int(row["Systolic Blood Pressure (mmHg)"]),
        "diastolic_bp": int(row["Diastolic Blood Pressure (mmHg)"]),
        "temperature": float(row["Body Temperature (°C)"]),
        "fall_detected": str(row["Fall Detection"]),
        "hr_alert": str(row["Heart Rate Alert"]),
        "spo2_alert": str(row["SpO2 Level Alert"]),
        "bp_alert": str(row["Blood Pressure Alert"]),
        "temp_alert": str(row["Temperature Alert"]),
        "timestamp": time.time()
    }

    m = json.dumps(record).encode()
    totals["raw"] += len(m)

    # zlib
    t = time.time()
    m_zlib = zlib.compress(m, level=9)
    t_zlib = (time.time() - t) * 1000
    totals["zlib"] += t_zlib
    totals["sz_zlib"] += len(m_zlib)

    # delta + zlib
    t = time.time()
    m_delta = zlib.compress(
        json.dumps(delta_encode(record)).encode(), level=9
    )
    t_delta = (time.time() - t) * 1000
    totals["delta"] += t_delta
    totals["sz_delta"] += len(m_delta)

    # lzma
    t = time.time()
    m_lzma = lzma.compress(m)
    t_lzma = (time.time() - t) * 1000
    totals["lzma"] += t_lzma
    totals["sz_lzma"] += len(m_lzma)

    # use zlib as final compressed data
    m_final = m_zlib

    # hash
    t = time.time()
    h = hashlib.sha256(m_final).digest()
    t_hash = (time.time() - t) * 1000
    totals["hash"] += t_hash

    # blind
    t = time.time()
    r = os.urandom(32)
    m_prime = bytes(a ^ b for a, b in zip(h, r[:len(h)]))
    t_blind = (time.time() - t) * 1000
    totals["blind"] += t_blind

    # sign
    t = time.time()
    signer = oqs.Signature("ML-DSA-65", secret_key=sk_user)
    sig = signer.sign(m_prime)
    t_sign = (time.time() - t) * 1000
    totals["sign"] += t_sign

    all_outputs.append({
        "patient_id": record["patient_id"],
        "device_id": device_id,
        "m_prime": m_prime.hex(),
        "device_sig": sig.hex(),
        "public_key": pk_user.hex()
    })

    all_secrets.append({
        "patient_id": record["patient_id"],
        "r": r.hex(),
        "h": h.hex()
    })

    results.append({
        "patient_id": record["patient_id"],
        "raw": len(m),
        "zlib": len(m_zlib),
        "delta": len(m_delta),
        "lzma": len(m_lzma),
        "hash_size": len(h),
        "sig_size": len(sig),
        "t_zlib": round(t_zlib, 4),
        "t_delta": round(t_delta, 4),
        "t_lzma": round(t_lzma, 4),
        "t_hash": round(t_hash, 4),
        "t_blind": round(t_blind, 4),
        "t_sign": round(t_sign, 4)
    })

    print(
        f"{record['patient_id']} | "
        f"Raw:{len(m)}B | "
        f"zlib:{len(m_zlib)}B | "
        f"delta:{len(m_delta)}B | "
        f"lzma:{len(m_lzma)}B | "
        f"Sign:{t_sign:.2f}ms"
    )

with open("phase2_outputs.json", "w") as f:
    json.dump(all_outputs, f)

with open("blinding_secrets.json", "w") as f:
    json.dump(all_secrets, f)

n = NUM_PATIENTS
avg_raw = totals["raw"] / n

print("\n" + "=" * 65)
print(f"RESULTS — {n} patients")
print("=" * 65)

print(f"\n{'Method':<18} {'Avg Size':>10} {'Ratio':>8} {'Avg Time':>12}")
print("-" * 52)
print(f"{'Raw':<18} {avg_raw:>10.1f}B {'1.00x':>8} {'—':>12}")
print(
    f"{'zlib':<18} "
    f"{totals['sz_zlib']/n:>10.1f}B "
    f"{totals['raw']/totals['sz_zlib']:>8.2f}x "
    f"{totals['zlib']/n:>10.4f} ms"
)
print(
    f"{'delta + zlib':<18} "
    f"{totals['sz_delta']/n:>10.1f}B "
    f"{totals['raw']/totals['sz_delta']:>8.2f}x "
    f"{totals['delta']/n:>10.4f} ms"
)
print(
    f"{'lzma':<18} "
    f"{totals['sz_lzma']/n:>10.1f}B "
    f"{totals['raw']/totals['sz_lzma']:>8.2f}x "
    f"{totals['lzma']/n:>10.4f} ms"
)

print(f"\n{'Operation':<25} {'Avg Time':>12}")
print("-" * 40)
print(f"{'Hashing (SHA-256)':<25} {totals['hash']/n:>10.4f} ms")
print(f"{'Blinding (XOR)':<25} {totals['blind']/n:>10.4f} ms")
print(f"{'Signing (ML-DSA-65)':<25} {totals['sign']/n:>10.4f} ms")

total_pipe = (
    totals["zlib"] + totals["hash"] +
    totals["blind"] + totals["sign"]
)
print(f"\nTotal pipeline per patient : {total_pipe/n:.4f} ms")
print(f"Total pipeline {n} patients  : {total_pipe:.4f} ms")
print(f"\nHash output size  : 32 bytes (fixed)")
print(f"Signature size    : {results[0]['sig_size']} bytes")
print(f"\nphase2_outputs.json  : saved")
print(f"blinding_secrets.json: saved")
