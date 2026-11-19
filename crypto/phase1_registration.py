import oqs
import json
import time
import hashlib

print("=== Phase 1: IoMT Device Registration ===\n")

# Generating ML-DSA-65 key pair
signer = oqs.Signature("ML-DSA-65")
pk_user = signer.generate_keypair()
sk_user = signer.export_secret_key()

# Creating device identity
device_id = "IoMT_Gateway_001"
timestamp = time.time()

# Creating registration record
registration = {
    "device_id": device_id,
    "public_key": pk_user.hex(),
    "timestamp": timestamp,
    "status": "active"
}

# Saving keys locally on Pi 
with open("device_keys.json", "w") as f:
    json.dump({
        "device_id": device_id,
        "public_key": pk_user.hex(),
        "secret_key": sk_user.hex()
    }, f)

print(f"Device ID          : {device_id}")
print(f"Public key size    : {len(pk_user)} bytes")
print(f"Private key size   : {len(sk_user)} bytes")
print(f"Keys saved locally : device_keys.json")
print(f"\n=== Registration Record to send to Registry ===")
print(f"Device ID          : {device_id}")
print(f"Public key         : {pk_user.hex()[:32]}...")
print(f"Timestamp          : {timestamp}")
print(f"\nPrivate key stays on Pi — never shared")
