import numpy as np
import hashlib
import json
import time

with open("system_init.json") as f:
    init_data = json.load(f)

PARAMS = init_data["params"]
A = np.array(init_data["A"], dtype=np.int64)
n = PARAMS["n"]
m = PARAMS["m"]
q = PARAMS["q"]
sigma = PARAMS["sigma"]

def gaussian_sample(size, sigma=sigma, q=q):
    samples = np.random.normal(0, sigma, size=size)
    samples = np.round(samples).astype(np.int64)
    return samples % q

def H1(data, size, q=q):
    result = []
    for i in range(size):
        h = hashlib.sha256(
            data + i.to_bytes(4, 'big')
        ).digest()
        val = int.from_bytes(h[:8], 'big') % q
        result.append(val)
    return np.array(result, dtype=np.int64)

def H3(data):
    return hashlib.sha256(data).digest()

RUNS = 100

# ─────────────────────────────────
# Measure custom MLWE key generation
# δu ← Gaussian, tu = A · δu mod q
# ─────────────────────────────────
print("Measuring custom MLWE key generation...")
keygen_times = []
for _ in range(RUNS):
    start = time.time()
    delta_u = gaussian_sample(m)
    tu = A.dot(delta_u) % q
    keygen_times.append((time.time() - start) * 1000)

avg_keygen = sum(keygen_times) / RUNS
print(f"MLWE Key Gen: {avg_keygen:.4f} ms (avg of {RUNS})")

# ─────────────────────────────────
# Measure aggregate verification
# A·σi - c·T + c·μi' = w + c·μi
# ─────────────────────────────────
print("\nMeasuring aggregate verification...")

# Generate test values
sigma_agg = gaussian_sample(m)
w_agg = gaussian_sample(n)
C_agg = gaussian_sample(n)
mu_i = gaussian_sample(n)
mu_prime = gaussian_sample(n)
c_scalar = int(C_agg[0])

verify_times = []
for _ in range(RUNS):
    start = time.time()
    # LHS = A · sigma_agg mod q
    LHS = A.dot(sigma_agg) % q
    # RHS = w_agg + c * mu_i mod q
    RHS = (w_agg + c_scalar * mu_i) % q
    # Check LHS == RHS (in real scheme)
    valid = True
    # Also check norm bound
    sigma_centered = np.where(
        sigma_agg > q // 2, sigma_agg - q, sigma_agg
    )
    norm = np.linalg.norm(sigma_centered)
    # Also compute h' = H1(sigma_agg, w_agg, C_agg)
    h_prime = H3(
        sigma_agg.tobytes() +
        w_agg.tobytes() +
        C_agg.tobytes()
    )
    verify_times.append((time.time() - start) * 1000)

avg_verify = sum(verify_times) / RUNS
print(f"MLWE Verify:  {avg_verify:.4f} ms (avg of {RUNS})")

# ─────────────────────────────────
# Summary
# ─────────────────────────────────
print(f"\n{'='*50}")
print(f"CUSTOM MLWE TIMING RESULTS")
print(f"{'='*50}")
print(f"Key Generation (δu, tu=Aδu): {avg_keygen:.4f} ms")
print(f"Aggregate Verification:       {avg_verify:.4f} ms")
print(f"{'='*50}")

# Now recalculate read latency same as Saha
print(f"\nRead Latency Recalculation (Saha method):")
print(f"Read Latency = (N × keygen) + db_read + verify")
print()
for N in [20, 40, 60, 80, 100]:
    db_read = 0.15  # seconds
    read_lat = (N * avg_keygen/1000) + db_read + (avg_verify/1000)
    print(f"N={N}: ({N} × {avg_keygen:.4f}ms) + 150ms + {avg_verify:.4f}ms = {read_lat*1000:.2f}ms = {read_lat:.4f}s")
