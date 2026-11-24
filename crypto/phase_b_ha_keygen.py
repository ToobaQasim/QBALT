import numpy as np
import hashlib
import json
import os
from itertools import combinations

print("=" * 60)
print("Phase b: Healthcare Authority Key Generation")
print("  (Shamir sharing + Lagrange + combined T + pairwise masks)")
print("=" * 60)

# ─────────────────────────────────────────
# Load system parameters
# ─────────────────────────────────────────
with open("system_init.json", "r") as f:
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
    samples = samples % q
    return samples

# ─────────────────────────────────────────
# Threshold parameters
# ─────────────────────────────────────────
n_ha = 3   # total HAs
t = 2      # threshold — need at least 2 out of 3

print(f"\nNumber of HAs     : {n_ha}")
print(f"Threshold t       : {t}")
print(f"Scheme            : {t} out of {n_ha}")

# ─────────────────────────────────────────
# Master secret and Shamir polynomial shares
# f(x) = s_master + a_1*x + ... + a_{t-1}*x^{t-1}
# Each coefficient is a vector of size m
# Share s_j = f(j) for j = 1, ..., n_ha
# Any t shares reconstruct s_master = f(0)
# ─────────────────────────────────────────
s_master = gaussian_sample(m)

poly_coeffs = [s_master]
for d in range(1, t):
    poly_coeffs.append(gaussian_sample(m))

def eval_shamir(coeffs, x, q):
    result = np.zeros(len(coeffs[0]), dtype=np.int64)
    xpow = 1
    for coeff in coeffs:
        result = (result + coeff * xpow) % q
        xpow = (xpow * x) % q
    return result

ha_keys = {}

for i in range(1, n_ha + 1):
    si = eval_shamir(poly_coeffs, i, q)
    ti = A.dot(si) % q

    ha_keys[f"HA{i}"] = {
        "secret_key": si.tolist(),
        "public_key": ti.tolist()
    }

    print(f"\nHA{i}:")
    print(f"  Share size  : {len(si)} elements")
    print(f"  PK size     : {len(ti)} elements")
    print(f"  PK sample   : {ti[:5]}...")

# ─────────────────────────────────────────
# Lagrange coefficients
# For signing set S, lambda_j = prod_{l in S, l!=j} l/(l-j) mod q
# Any t out of n_ha HAs can reconstruct; coefficients depend on S
# ─────────────────────────────────────────
print(f"\n--- Lagrange Coefficients ---")

def mod_inverse(a, mod):
    a = a % mod
    g, x, _ = extended_gcd(a, mod)
    if g != 1:
        raise ValueError(f"No modular inverse for {a} mod {mod}")
    return x % mod

def extended_gcd(a, b):
    if a == 0:
        return b, 0, 1
    g, x, y = extended_gcd(b % a, a)
    return g, y - (b // a) * x, x

def compute_lagrange(S, q):
    lag = {}
    for j in S:
        lam = 1
        for l in S:
            if l != j:
                num = l % q
                den = (l - j) % q
                lam = (lam * num % q) * mod_inverse(den, q) % q
        lag[j] = int(lam)
    return lag

# Default signing set S = {1, 2} (first t HAs)
S_default = list(range(1, t + 1))
lagrange_default = compute_lagrange(S_default, q)

for j in S_default:
    ha_keys[f"HA{j}"]["lagrange"] = lagrange_default[j]
    print(f"  lambda_{j} (S={S_default}) = {lagrange_default[j]}")

# Lagrange for all possible t-subsets
all_lagrange = {}
for subset in combinations(range(1, n_ha + 1), t):
    S_sub = list(subset)
    all_lagrange[str(S_sub)] = compute_lagrange(S_sub, q)

# Every HA can participate — store coefficients for alternate subsets
for i in range(1, n_ha + 1):
    if "lagrange" not in ha_keys[f"HA{i}"]:
        # Find a subset containing this HA
        for key, lags in all_lagrange.items():
            if i in lags:
                ha_keys[f"HA{i}"]["lagrange"] = lags[i]
                print(f"  lambda_{i} (S={key}) = {lags[i]}")
                break

# ─────────────────────────────────────────
# Combined public key T
# T = sum( lambda_j * t_j ) mod q   for j in S
# By Shamir reconstruction: T = A * s_master
# ─────────────────────────────────────────
print(f"\n--- Combined Public Key T ---")

T = np.zeros(n, dtype=np.int64)
for j in S_default:
    tj = np.array(ha_keys[f"HA{j}"]["public_key"], dtype=np.int64)
    lam_j = lagrange_default[j]
    T = (T + lam_j * tj) % q

print(f"  T size      : {len(T)} elements")
print(f"  T sample    : {T[:5]}...")

# Verify Shamir reconstruction: T should equal A * s_master = A * f(0)
T_direct = A.dot(s_master) % q
shamir_ok = np.array_equal(T % q, T_direct % q)
print(f"  Shamir check: {'OK' if shamir_ok else 'MISMATCH'}")

# ─────────────────────────────────────────
# Pairwise mask seeds
# Each pair (j, j') shares a seed for PRF masks
# Masks cancel when partial sigs from t HAs are summed
# ─────────────────────────────────────────
print(f"\n--- Pairwise Mask Seeds ---")

pairwise_seeds = {}
for j in range(1, n_ha + 1):
    for jp in range(j + 1, n_ha + 1):
        seed = os.urandom(32).hex()
        pairwise_seeds[f"HA{j}_HA{jp}"] = seed
        print(f"  seed(HA{j}, HA{jp}) = {seed[:16]}...")

# ─────────────────────────────────────────
# Save
# ─────────────────────────────────────────
output = {
    "n_ha": n_ha,
    "threshold": t,
    "signing_set": S_default,
    "lagrange_coefficients": {str(k): v for k, v in lagrange_default.items()},
    "all_lagrange": {k: {str(kk): vv for kk, vv in v.items()}
                     for k, v in all_lagrange.items()},
    "combined_public_key_T": T.tolist(),
    "pairwise_seeds": pairwise_seeds,
    "ha_keys": {}
}

for ha_id, keys in ha_keys.items():
    output["ha_keys"][ha_id] = keys

with open("ha_keys.json", "w") as f:
    json.dump(output, f)

print(f"\nHA keys saved: ha_keys.json")
print(f"  Shamir shares, Lagrange coefficients, combined T, pairwise seeds")
print(f"  Any {t} out of {n_ha} HAs can reconstruct and sign")
print(f"{'=' * 60}")
