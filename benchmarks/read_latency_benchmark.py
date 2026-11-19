import requests
import time
import json
import numpy as np

BLOCKCHAIN_URL = "http://192.168.0.19:3000"

block_counts = [20, 40, 60, 80, 100]
results = {}

total_submitted = 0
stored_hashes = []

print("=" * 50)
print("Read Latency vs Number of Blocks")
print("=" * 50)

for target_blocks in block_counts:
    # Submit transactions to reach target block count
    while total_submitted < target_blocks:
        total_submitted += 1
        now = time.time()
        rand = np.random.randint(0, 999999999)
        h = f"readtest_{total_submitted}_{int(now)}_{rand}"

        tx = {
            "h": h,
            "sigma_agg": list(range(10)),
            "w_agg": list(range(5)),
            "C_agg": list(range(5)),
            "Li_list": [[total_submitted, rand, int(now)]],
            "device_id": "IoMT_Gateway_002",
            "patient_ids": [f"P{total_submitted}"],
            "num_patients": 1,
            "timestamp": now
        }

        try:
            requests.post(
                f"{BLOCKCHAIN_URL}/transaction/submit",
                json=tx, timeout=30
            )
            stored_hashes.append(h)
        except:
            pass

    # Now measure read latency 20 times
    read_times = []
    for run in range(20):
        # Pick a random stored hash to read
        h = stored_hashes[
            np.random.randint(0, len(stored_hashes))
        ]
        start = time.time()
        try:
            r = requests.get(
                f"{BLOCKCHAIN_URL}/transaction/{h}",
                timeout=30
            )
            elapsed = (time.time() - start)
            if r.status_code == 200:
                read_times.append(elapsed)
        except:
            pass

    avg_read = sum(read_times) / len(read_times)
    results[target_blocks] = round(avg_read, 4)
    print(f"Blocks: {target_blocks} | "
          f"Read Latency: {avg_read:.4f}s | "
          f"Runs: {len(read_times)}")

print("\n" + "=" * 50)
print("FINAL RESULTS")
print("=" * 50)
print(f"\n{'Blocks':<10} {'Read Latency (s)':>18}")
print("-" * 30)
for b in block_counts:
    print(f"{b:<10} {results[b]:>18.4f}")

with open("read_latency_results.json", "w") as f:
    json.dump(results, f, indent=2)

print("\nSaved: read_latency_results.json")
