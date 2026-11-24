#!/usr/bin/env python3
"""
read_latency_benchmark.py
QBALT Read Latency Benchmark
Measures ReadDeviceRecords latency at different record counts [10,50,100,200,500].
Submits records via REST server, then reads them back via GET.
Output: JSON compatible with fig_read_latency.py
"""

import requests
import json
import time
import hashlib
import numpy as np
import os

REST_URL = "http://localhost:3000"

RECORD_COUNTS = [10, 50, 100, 200, 500]
RUNS = 5

q = 8380417
n = 256
m = 512

device_id = "IoMT_Gateway_002"


def make_dummy_record(idx):
    """Generate a dummy QBALT transaction record with correct fields."""
    sigma_agg = list(np.random.randint(0, q, size=m, dtype=np.int64).tolist())
    w_agg = list(np.random.randint(0, q, size=n, dtype=np.int64).tolist())
    c_agg = list(np.random.randint(0, q, size=n, dtype=np.int64).tolist())

    combined = (
        np.array(sigma_agg, dtype=np.int64).tobytes() +
        np.array(w_agg, dtype=np.int64).tobytes() +
        np.array(c_agg, dtype=np.int64).tobytes()
    )
    hash_check = hashlib.sha256(combined).hexdigest()

    mldsa_sig = os.urandom(3309).hex()

    return {
        "device_id": device_id,
        "sigma_agg": sigma_agg,
        "w_agg": w_agg,
        "c_agg": c_agg,
        "hash_check": hash_check,
        "mldsa_sig": mldsa_sig,
        "timestamp": time.time()
    }


def submit_records(count):
    """Submit 'count' records via StoreHealthData."""
    for i in range(count):
        record = make_dummy_record(i)
        try:
            resp = requests.post(
                f"{REST_URL}/transaction/submit",
                json=record,
                timeout=30
            )
            if resp.status_code != 200:
                print(f"  Warning: submit {i} returned {resp.status_code}")
        except Exception as e:
            print(f"  Error submitting record {i}: {e}")


def measure_read_latency(count, runs):
    """Measure read latency for the given record count."""
    times = []
    for r in range(runs):
        start = time.perf_counter()
        try:
            resp = requests.get(
                f"{REST_URL}/transaction/{device_id}",
                timeout=60
            )
            elapsed = (time.perf_counter() - start) * 1000
            if resp.status_code == 200:
                times.append(elapsed)
            else:
                print(f"  Run {r+1}: status {resp.status_code}")
        except Exception as e:
            print(f"  Run {r+1}: error {e}")
    return times


print("=" * 60)
print("QBALT Read Latency Benchmark")
print("=" * 60)
print(f"Record counts: {RECORD_COUNTS}")
print(f"Runs per count: {RUNS}")
print(f"REST server: {REST_URL}")
print()

results = {}

for count in RECORD_COUNTS:
    print(f"\n--- {count} records ---")

    print(f"  Submitting {count} records...")
    submit_records(count)

    print(f"  Measuring read latency ({RUNS} runs)...")
    times = measure_read_latency(count, RUNS)

    if times:
        avg_ms = sum(times) / len(times)
        std_ms = float(np.std(times))
        results[count] = {
            "avg_ms": round(avg_ms, 2),
            "std_ms": round(std_ms, 2),
            "all_ms": [round(t, 2) for t in times]
        }
        print(f"  Avg: {avg_ms:.2f} ms, Std: {std_ms:.2f} ms")
    else:
        print(f"  No successful reads")
        results[count] = {"avg_ms": 0, "std_ms": 0, "all_ms": []}

# ─── Summary ───
print(f"\n{'='*60}")
print("READ LATENCY SUMMARY")
print(f"{'='*60}")
print(f"{'Records':<12} {'Avg (ms)':<12} {'Std (ms)':<12}")
print("-" * 36)
for count in RECORD_COUNTS:
    r = results[count]
    print(f"{count:<12} {r['avg_ms']:<12} {r['std_ms']:<12}")

# Output for fig_read_latency.py
proposed = [results[c]["avg_ms"] for c in RECORD_COUNTS]
print(f"\nValues for fig_read_latency.py:")
print(f"proposed = {proposed}")

output = {
    "record_counts": RECORD_COUNTS,
    "proposed_ms": proposed,
    "details": results,
    "runs": RUNS,
    "device_id": device_id
}
with open("read_latency_results.json", "w") as f:
    json.dump(output, f, indent=2)
print(f"\nSaved: read_latency_results.json")
