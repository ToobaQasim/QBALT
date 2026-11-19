import json
import requests
import time

# Load real keys from Phase c
with open("user_keys.json") as f:
    user_data = json.load(f)

BLOCKCHAIN_URL = "http://192.168.0.19:3000"

device_id = "IoMT_Gateway_002"
pk_mldsa = user_data["pk_mldsa"]
PIDu = user_data["PIDu"]
timestamp = time.time()

print(f"Registering {device_id} on blockchain...")

payload = {
    "device_id": device_id,
    "public_key": pk_mldsa,
    "PIDu": PIDu,
    "timestamp": timestamp
}

try:
    start = time.time()
    response = requests.post(
        f"{BLOCKCHAIN_URL}/device/register",
        json=payload,
        timeout=30
    )
    latency = (time.time() - start) * 1000

    result = response.json()
    print(f"Result    : {result}")
    print(f"Latency   : {latency:.2f} ms")

except Exception as e:
    print(f"Error: {e}")
