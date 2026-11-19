import numpy as np
import json
import hashlib
import os

print("=" * 60)
print("Phase a: System Initialization")
print("=" * 60)

# ─────────────────────────────────────────
# Lattice Parameters
# Standard values
# Same q as ML-DSA for consistency
# ─────────────────────────────────────────
PARAMS = {
    "n": 256,        # lattice dimension
    "m": 512,        # matrix columns
    "q": 8380417,    # prime modulus (same as ML-DSA)
    "sigma": 3.0,    # Gaussian standard deviation
    "beta": 1000,    # norm bound for signature validity
}

n = PARAMS["n"]
m = PARAMS["m"]
q = PARAMS["q"]
sigma = PARAMS["sigma"]
beta = PARAMS["beta"]

print(f"\nLattice Parameters:")
print(f"n (dimension)     : {n}")
print(f"m (matrix cols)   : {m}")
print(f"q (modulus)       : {q}")
print(f"sigma (Gaussian)  : {sigma}")
print(f"beta (norm bound) : {beta}")

# ─────────────────────────────────────────
# Generate Public Matrix A
# A is n x m matrix of random integers mod q
# Same A is shared across all entities
# Generated once and saved
# ─────────────────────────────────────────
print(f"\nGenerating public matrix A ({n}x{m})...")
np.random.seed(42)  # fixed seed so everyone gets same A
A = np.random.randint(0, q, size=(n, m), dtype=np.int64)
print(f"Matrix A shape    : {A.shape}")
print(f"Matrix A sample   : {A[0][:5]}...")

# ─────────────────────────────────────────
# Gaussian Sampling Function
# Returns vector of small integers
# following Gaussian distribution
# Values are rounded and reduced mod q
# ─────────────────────────────────────────
def gaussian_sample(size, sigma=sigma, q=q):
    """
    Sample a vector from discrete Gaussian distribution.
    Returns small integers centered around 0.
    """
    samples = np.random.normal(0, sigma, size=size)
    samples = np.round(samples).astype(np.int64)
    samples = samples % q
    return samples

# Test Gaussian sampling
test_sample = gaussian_sample(10)
print(f"\nGaussian sample (size 10): {test_sample}")
print(f"Values are small and near 0 before mod q")

# ─────────────────────────────────────────
# Hash Functions
# H1: general hash → vector in Rq^m
# H2: challenge hash → small challenge
# H3: commitment hash → bytes
# ─────────────────────────────────────────
def H1(data: bytes, size: int, q: int = q) -> np.ndarray:
    """Hash to a vector of size m mod q"""
    result = []
    for i in range(size):
        h = hashlib.sha256(data + i.to_bytes(4, 'big')).digest()
        val = int.from_bytes(h[:8], 'big') % q
        result.append(val)
    return np.array(result, dtype=np.int64)

def H2(data: bytes, n: int, q: int = q) -> np.ndarray:
    """Hash to challenge vector of size n mod q"""
    result = []
    for i in range(n):
        h = hashlib.sha256(data + i.to_bytes(4, 'big')).digest()
        val = int.from_bytes(h[:8], 'big') % q
        result.append(val)
    return np.array(result, dtype=np.int64)

def H3(data: bytes) -> bytes:
    """Standard SHA-256 hash"""
    return hashlib.sha256(data).digest()

print(f"\nHash functions H1, H2, H3 defined")

# ─────────────────────────────────────────
# Save everything to file
# All entities load this same file
# Pi loads it, HAs load it, Aggregator loads it
# ─────────────────────────────────────────
init_data = {
    "params": PARAMS,
    "A": A.tolist()  # save matrix as list
}

with open("system_init.json", "w") as f:
    json.dump(init_data, f)

print(f"\nSystem parameters saved: system_init.json")
print(f"All entities (Pi, HAs, Aggregator) will load this file")

print(f"\n{'=' * 60}")
print(f"Initialization complete")
print(f"{'=' * 60}")
