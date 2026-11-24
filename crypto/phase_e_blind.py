import numpy as np
import hashlib
import json
import time
import pandas as pd
import zlib
import oqs
import os

print("=" * 60)
print("Phase e: Data Collection and Blind Request Generation")
print("  (Commit-reveal + sparse challenge + ML-DSA on c_i)")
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
beta = PARAMS["beta"]

device_id = user_data["device_id"]
PIDu = np.array(user_data["PIDu"], dtype=np.int64)
TSu = user_data["TSu"]

T = np.array(ha_data["combined_public_key_T"], dtype=np.int64)

HA_IDS = ["HA1", "HA2", "HA3"]
THRESHOLD = ha_data["threshold"]
NUM_PATIENTS = 1000

# Sparse challenge weight (matching ML-DSA-65)
TAU = 49

# Blinding polynomial parameters
BLIND_SIGMA = 50     # std dev for b_i sampling
BLIND_BOUND = 256    # rejection bound on ||b_i||_inf

print(f"Device ID     : {device_id}")
print(f"Threshold     : {THRESHOLD} out of {len(HA_IDS)}")
print(f"Challenge tau : {TAU}")

# ─────────────────────────────────────────
# Hash and utility functions
# ─────────────────────────────────────────
def H1(data: bytes, size: int, q: int = q):
    result = []
    for i in range(size):
        h = hashlib.sha256(data + i.to_bytes(4, 'big')).digest()
        val = int.from_bytes(h[:8], 'big') % q
        result.append(val)
    return np.array(result, dtype=np.int64)


def H2_challenge(seed: bytes, n: int, tau: int = TAU):
    """Hash to sparse +/-1 polynomial with exactly tau non-zero coefficients.
    Uses SHAKE-256 with Fisher-Yates placement (SampleInBall)."""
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


def H3(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def gaussian_sample(size, sigma=sigma, q=q):
    samples = np.random.normal(0, sigma, size=size)
    samples = np.round(samples).astype(np.int64)
    samples = samples % q
    return samples


def sample_blinding_poly(n, sigma_b=BLIND_SIGMA, bound=BLIND_BOUND, q=q):
    """Sample blinding polynomial b with rejection on infinity norm."""
    while True:
        b = np.random.normal(0, sigma_b, size=n)
        b = np.round(b).astype(np.int64)
        if np.max(np.abs(b)) <= bound:
            return b % q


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


def pairwise_mask(ha_idx, signing_set, seeds, session_id, tag, size, q):
    """Compute net pairwise PRF mask for HA ha_idx in signing set."""
    mask = np.zeros(size, dtype=np.int64)
    for jp in signing_set:
        if jp == ha_idx:
            continue
        pair = f"HA{min(ha_idx,jp)}_HA{max(ha_idx,jp)}"
        if pair not in seeds:
            continue
        seed = bytes.fromhex(seeds[pair])
        prf = H1(seed + tag + session_id, size)
        if jp > ha_idx:
            mask = (mask + prf) % q
        else:
            mask = (mask - prf + q) % q
    return mask


def check_norm(v, bound, q):
    """Check infinity norm of v (signed interpretation mod q)."""
    signed = np.where(v > q // 2, v.astype(np.int64) - q, v.astype(np.int64))
    return int(np.max(np.abs(signed))), np.max(np.abs(signed)) < bound


# ─────────────────────────────────────────
# ML-DSA-65 for request authentication
# ─────────────────────────────────────────
print(f"\nInitializing ML-DSA-65 for request signing...")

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

# ─────────────────────────────────────────
# Signing set and HA simulation data
# ─────────────────────────────────────────
signing_set = ha_data["signing_set"]  # e.g. [1, 2]
lag_key = str(signing_set)

# Load Lagrange coefficients for this signing set
if "all_lagrange" in ha_data and lag_key in ha_data["all_lagrange"]:
    lagrange_S = ha_data["all_lagrange"][lag_key]
else:
    lagrange_S = ha_data["lagrange_coefficients"]

pairwise_seeds = ha_data["pairwise_seeds"]

all_results = []
blinding_secrets = []

# timing totals
t_compress_total = 0
t_digest_total = 0
t_blind_total = 0
t_mldsa_sign_total = 0
t_ha_commit_total = 0
t_ha_sign_total = 0
t_unblind_total = 0

norm_warnings = 0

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

    # ─── Step 3: Message digest mu_i = H1(C_i || PID || TS) ───
    t0 = time.time()
    current_TS = time.time()
    digest_input = Ci + PIDu.tobytes() + str(current_TS).encode()
    mu_i = H1(digest_input, n)
    t_digest_total += (time.time() - t0) * 1000

    # ─── Step 4: Generate blinding values ───
    # r_i: blinding vector (Gaussian, size m)
    # b_i: blinding polynomial (size n, rejection sampled)
    # N_i: nonce for linkability
    # L_i = H1(PID || N_i)
    t0 = time.time()
    r_i = gaussian_sample(m)
    b_i = sample_blinding_poly(n)
    N_i = os.urandom(16)
    L_i = H1(PIDu.tobytes() + N_i, n)
    t_blind_total += (time.time() - t0) * 1000

    # ─── Step 5: ML-DSA sign the request ───
    # Sign (mu_i || PID || TS || L_i)
    t0 = time.time()
    sign_data = mu_i.tobytes() + PIDu.tobytes() + str(current_TS).encode() + L_i.tobytes()
    mldsa_sig = mldsa.sign(sign_data)
    t_mldsa_sign_total += (time.time() - t0) * 1000

    # ─── Step 6: HA Commit Round ───
    # Send request metadata to each HA
    # HA generates y_j, returns commitment w_j = A*y_j + mask
    # Gateway does NOT send r_i or b_i to HAs
    session_id = H3(patient_id.encode() + str(current_TS).encode())

    t0 = time.time()
    ha_state = {}  # store y_j for sign round

    w_parts = []
    for ha_id in [f"HA{j}" for j in signing_set]:
        ha_idx = int(ha_id[2:])
        s_j = np.array(ha_data["ha_keys"][ha_id]["secret_key"], dtype=np.int64)

        # HA generates commitment
        y_j = gaussian_sample(m)
        w_j = A.dot(y_j) % q

        # Pairwise mask on w_j (size n)
        mask_w = pairwise_mask(ha_idx, signing_set, pairwise_seeds,
                               session_id, b"w", n, q)
        w_j = (w_j + mask_w) % q

        ha_state[ha_id] = {"y_j": y_j, "s_j": s_j}
        w_parts.append(w_j)

    t_ha_commit_total += (time.time() - t0) * 1000

    # ─── Step 7: Combine commitments and compute blinded challenge ───
    t0 = time.time()

    # w = sum(w_j) — masks cancel
    w = np.zeros(n, dtype=np.int64)
    for w_j in w_parts:
        w = (w + w_j) % q

    # w* = w + A*r_i + poly_mult(b_i, T) mod q
    A_ri = A.dot(r_i) % q
    bT = poly_mult(b_i, T, n, q)
    w_star = (w + A_ri + bT) % q

    # c* = H2_challenge(w* || mu_i) — sparse +/-1 polynomial
    c_star = H2_challenge(w_star.tobytes() + mu_i.tobytes(), n)

    # c_i = c* + b_i mod q — blinded challenge (polynomial addition)
    c_i = (c_star + b_i) % q

    t_blind_total += (time.time() - t0) * 1000

    # ─── Step 8: ML-DSA sign the blinded challenge c_i ───
    t0 = time.time()
    mldsa_sig_ci = mldsa.sign(c_i.tobytes() + session_id)
    t_mldsa_sign_total += (time.time() - t0) * 1000

    # ─── Step 9: HA Sign Round ───
    # Send c_i + ML-DSA sig to each HA
    # HA verifies ML-DSA, computes z_j = y_j + lambda_j * poly_mult_vec(c_i, s_j) + mask
    t0 = time.time()
    z_parts = []

    for ha_id in [f"HA{j}" for j in signing_set]:
        ha_idx = int(ha_id[2:])
        y_j = ha_state[ha_id]["y_j"]
        s_j = ha_state[ha_id]["s_j"]

        # Lagrange coefficient for this HA in this signing set
        lam_j = int(lagrange_S[str(ha_idx)])

        # z_j = y_j + lambda_j * poly_mult_vec(c_i, s_j) mod q
        cs = poly_mult_vec(c_i, s_j, n, q)
        z_j = (y_j + lam_j * cs) % q

        # Pairwise mask on z_j (size m)
        mask_z = pairwise_mask(ha_idx, signing_set, pairwise_seeds,
                               session_id, b"z", m, q)
        z_j = (z_j + mask_z) % q

        z_parts.append(z_j)

    t_ha_sign_total += (time.time() - t0) * 1000

    # ─── Step 10: Combine partial signatures and unblind ───
    t0 = time.time()

    # z = sum(z_j) — masks cancel
    z = np.zeros(m, dtype=np.int64)
    for z_j in z_parts:
        z = (z + z_j) % q

    # sigma_i = z + r_i mod q (unblinding)
    sigma_i = (z + r_i) % q

    # Norm check on sigma_i
    sigma_norm, norm_ok = check_norm(sigma_i, beta, q)
    if not norm_ok:
        norm_warnings += 1

    t_unblind_total += (time.time() - t0) * 1000

    # Save blinding secrets for verification
    blinding_secrets.append({
        "patient_id": patient_id,
        "r_i": r_i.tolist(),
        "b_i": b_i.tolist(),
        "N_i": N_i.hex()
    })

    all_results.append({
        "patient_id": patient_id,
        "sigma_i": sigma_i.tolist(),
        "w_star": w_star.tolist(),
        "c_star": c_star.tolist(),
        "c_i": c_i.tolist(),
        "mu_i": mu_i.tolist(),
        "L_i": L_i.tolist(),
        "Ci_hex": Ci.hex(),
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
print(f"Norm warnings          : {norm_warnings}")
print()
print(f"{'Operation':<35} {'Avg Time':>12}")
print(f"{'-'*50}")
print(f"{'Compression (zlib)':<35} {t_compress_total/n_success:>10.4f} ms")
print(f"{'Message digest H1':<35} {t_digest_total/n_success:>10.4f} ms")
print(f"{'Blinding (r_i, b_i, w*, c*)':<35} {t_blind_total/n_success:>10.4f} ms")
print(f"{'ML-DSA-65 sign (request + c_i)':<35} {t_mldsa_sign_total/n_success:>10.4f} ms")
print(f"{'HA commit round':<35} {t_ha_commit_total/n_success:>10.4f} ms")
print(f"{'HA sign round':<35} {t_ha_sign_total/n_success:>10.4f} ms")
print(f"{'Unblinding + norm check':<35} {t_unblind_total/n_success:>10.4f} ms")

total_avg = (
    t_compress_total + t_digest_total +
    t_blind_total + t_mldsa_sign_total +
    t_ha_commit_total + t_ha_sign_total +
    t_unblind_total
) / n_success

print(f"{'-'*50}")
print(f"{'Total per patient':<35} {total_avg:>10.4f} ms")
print(f"{'Total '+str(NUM_PATIENTS)+' patients':<35} {total_avg*n_success:>10.4f} ms")
print(f"\nResults saved: phase_e_results.json")
print(f"Blinding secrets saved: blinding_secrets.json")
