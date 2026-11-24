import json
import requests
import time

BLOCKCHAIN_URL = "http://192.168.0.19:3000"

# Load the aggregate transaction (from phase_g)
with open("blockchain_transaction.json") as f:
    transaction = json.load(f)

# Update timestamp to current time
transaction["timestamp"] = time.time()

print(f"Submitting transaction to blockchain...")
print(f"Device ID      : {transaction['device_id']}")
print(f"Num patients   : {transaction['num_patients']}")
print(f"Per-record entries: {len(transaction.get('per_record', []))}")
print(f"Hash (h)       : {transaction['h'][:32]}...")
print(f"Has ML-DSA sig : {'mldsa_sig' in transaction}")
print(f"Has c_agg      : {'c_agg' in transaction}")
print(f"Has w_agg      : {'w_agg' in transaction}")

try:
    start = time.time()
    response = requests.post(
        f"{BLOCKCHAIN_URL}/transaction/submit",
        json=transaction,
        timeout=60
    )
    latency = (time.time() - start) * 1000

    result = response.json()
    print(f"\nResult         : {result.get('message')}")
    print(f"Success        : {result.get('success')}")
    print(f"TX ID          : {result.get('tx_id', '')[:32]}...")
    print(f"Submitted at   : {result.get('submitted_at')}")
    print(f"Latency        : {latency:.2f} ms")

except Exception as e:
    print(f"Error: {e}")
