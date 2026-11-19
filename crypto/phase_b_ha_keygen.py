import numpy as np
import hashlib
import json
import os

print("=" * 60)
print("Phase b: Healthcare Authority Key Generation")
print("  (Updated: Lagrange + combined T + pairwise masks)")
print("=" * 60)

# Load system parameters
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
# Generate key pair for each HA
# Secret key s_j = Gaussian vector of size m
# Public key t_j = A . s_j mod q
# ─────────────────────────────────────────
ha_keys = {}

for i in range(1, n_ha + 1):
    si = gaussian_sample(m)
    ti = A.dot(si) % q

    ha_keys[f"HA{i}"] = {
        "secret_key": si.tolist(),
        "public_key": ti.tolist()
    }

    print(f"\nHA{i}:")
    print(f"  Secret key size : {len(si)} elements")
    print(f"  Public key size : {len(ti)} elements")
    print(f"  Public key sample: {ti[:5]}...")

# ─────────────────────────────────────────
# Lagrange coefficients
# For threshold set S = {1, 2, ..., t}, compute:
#   lambda_j = product_{l in S, l != j} (l / (l - j)) mod q
# These weight each HA's share so t shares reconstruct
# ─────────────────────────────────────────
print(f"\n--- Lagrange Coefficients ---")

def mod_inverse(a, mod):
    """Extended GCD to find modular inverse"""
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

# Default signing set S = {1, 2, ..., t} (first t HAs)
S = list(range(1, t + 1))
lagrange = {}

for j in S:
    lam = 1
    for l in S:
        if l != j:
            num = l % q
            den = (l - j) % q
            lam = (lam * num % q) * mod_inverse(den, q) % q
    lagrange[j] = int(lam)
    print(f"  lambda_{j} = {lam}")

# Store Lagrange coefficients in ha_keys
for j in S:
    ha_keys[f"HA{j}"]["lagrange"] = lagrange[j]
# HAs not in default set get lagrange=0 (won't sign by default)
for i in range(t + 1, n_ha + 1):
    ha_keys[f"HA{i}"]["lagrange"] = 0

# ─────────────────────────────────────────
# Combined public key T
# T = sum( lambda_j * t_j ) mod q   for j in S
# This is the aggregated public key used for verification
# ─────────────────────────────────────────
print(f"\n--- Combined Public Key T ---")

T = np.zeros(n, dtype=np.int64)
for j in S:
    tj = np.array(ha_keys[f"HA{j}"]["public_key"], dtype=np.int64)
    lam_j = lagrange[j]
    T = (T + lam_j * tj) % q

print(f"  T size          : {len(T)} elements")
print(f"  T sample        : {T[:5]}...")

# ─────────────────────────────────────────
# Pairwise mask seeds
# Each pair (j, j') shares a seed for PRF masks
# m_j = sum_{j'>j} PRF(seed_{j,j'}, sid) - sum_{j'<j} PRF(seed_{j',j}, sid)
# Masks cancel out when partial sigs are summed
# ─────────────────────────────────────────
print(f"\n--- Pairwise Mask Seeds ---")

pairwise_seeds = {}
for j in range(1, n_ha + 1):
    for jp in range(j + 1, n_ha + 1):
        seed = os.urandom(32).hex()
        pairwise_seeds[f"HA{j}_HA{jp}"] = seed
        print(f"  seed(HA{j}, HA{jp}) = {seed[:16]}...")

# ─────────────────────────────────────────
# Save everything
# ─────────────────────────────────────────
output = {
    "n_ha": n_ha,
    "threshold": t,
    "signing_set": S,
    "lagrange_coefficients": {str(k): v for k, v in lagrange.items()},
    "combined_public_key_T": T.tolist(),
    "pairwise_seeds": pairwise_seeds,
    "ha_keys": {}
}

for ha_id, keys in ha_keys.items():
    output["ha_keys"][ha_id] = keys

with open("ha_keys.json", "w") as f:
    json.dump(output, f)

print(f"\nHA keys saved: ha_keys.json")
print(f"  Includes: Lagrange coefficients, combined T, pairwise seeds")
print(f"  In real deployment each HA only has its own secret key + shared seeds")
print(f"{'=' * 60}")
