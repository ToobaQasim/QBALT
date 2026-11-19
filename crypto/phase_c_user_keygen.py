import numpy as np
import json
import hashlib
import time
import oqs

print("=" * 60)
print("Phase c and d: User Key Generation and Registration")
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

def H1(data: bytes, size: int, q: int = q) -> np.ndarray:
    result = []
    for i in range(size):
        h = hashlib.sha256(
            data + i.to_bytes(4, 'big')
        ).digest()
        val = int.from_bytes(h[:8], 'big') % q
        result.append(val)
    return np.array(result, dtype=np.int64)

# ─────────────────────────────────────────
# Phase c: User lattice key generation
# ─────────────────────────────────────────
print("\n--- Phase c: Lattice Key Generation ---")

# Sample secret key from Gaussian
delta_u = gaussian_sample(m)

# Compute public key tu = A · delta_u mod q
tu = A.dot(delta_u) % q

print(f"Secret key (delta_u) size : {len(delta_u)}")
print(f"Public key (tu) size      : {len(tu)}")
print(f"Public key sample         : {tu[:5]}...")

# ─────────────────────────────────────────
# Phase c: ML-DSA key generation
# Used for device authentication
# ─────────────────────────────────────────
print("\n--- ML-DSA-65 Key Generation ---")
signer = oqs.Signature("ML-DSA-65")
pk_mldsa = signer.generate_keypair()
sk_mldsa = signer.export_secret_key()

print(f"ML-DSA public key size : {len(pk_mldsa)} bytes")
print(f"ML-DSA private key size: {len(sk_mldsa)} bytes")

# ─────────────────────────────────────────
# Phase d: User Registration
# Compute pseudonym PIDu
# ─────────────────────────────────────────
print("\n--- Phase d: User Registration ---")

device_id = "IoMT_Gateway_001"
ryu = np.random.bytes(32)  # random nonce
TSu = time.time()          # timestamp

# PIDu = H1(DIDu || ryu) — pseudonym derivation
pid_input = (device_id.encode() + ryu)
PIDu = H1(pid_input, n)

print(f"Device ID  : {device_id}")
print(f"Timestamp  : {TSu}")
print(f"PIDu size  : {len(PIDu)} elements")
print(f"PIDu sample: {PIDu[:5]}...")

# ─────────────────────────────────────────
# Save all keys and identity info
# ─────────────────────────────────────────
user_data = {
    "device_id": device_id,
    "TSu": TSu,
    "ryu": ryu.hex(),
    "PIDu": PIDu.tolist(),
    "delta_u": delta_u.tolist(),   # lattice secret key
    "tu": tu.tolist(),             # lattice public key
    "pk_mldsa": pk_mldsa.hex(),    # ML-DSA public key
    "sk_mldsa": sk_mldsa.hex()     # ML-DSA private key
}

with open("user_keys.json", "w") as f:
    json.dump(user_data, f)

# ─────────────────────────────────────────
# Registration record for blockchain
# Only public info goes to blockchain
# ─────────────────────────────────────────
registration = {
    "device_id": device_id,
    "PIDu": PIDu.tolist(),
    "PKu": tu.tolist(),
    "TSu": TSu
}

with open("registration_record.json", "w") as f:
    json.dump(registration, f)

print(f"\nUser keys saved        : user_keys.json")
print(f"Registration record    : registration_record.json")
print(f"(registration_record goes to blockchain/registry)")
print(f"(user_keys stays on Pi — never shared)")
