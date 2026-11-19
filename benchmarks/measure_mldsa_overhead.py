import oqs
import time
import numpy as np

RUNS = 100

# ML-DSA-65 operations
sig = oqs.Signature('ML-DSA-65')
pk = sig.generate_keypair()

# Create a test message
test_msg = b"PID_test||TS_test||sid_test||S_test"

# Measure signing
sign_times = []
for _ in range(RUNS):
    sig2 = oqs.Signature('ML-DSA-65')
    pk2 = sig2.generate_keypair()
    start = time.time()
    signature = sig2.sign(test_msg)
    sign_times.append((time.time() - start) * 1000)

avg_sign = sum(sign_times) / RUNS

# Measure verification
verify_times = []
for _ in range(RUNS):
    start = time.time()
    valid = sig.verify(test_msg, signature, pk)
    verify_times.append((time.time() - start) * 1000)

avg_verify = sum(verify_times) / RUNS

print("=" * 50)
print("ML-DSA-65 Overhead for Updated Scheme")
print("=" * 50)
print(f"ML-DSA Sign:   {avg_sign:.4f} ms")
print(f"ML-DSA Verify: {avg_verify:.4f} ms")
print()
print("New operations per patient (t=2):")
print(f"  Sign request:          {avg_sign:.4f} ms")
print(f"  HA verify request x2:  {2*avg_verify:.4f} ms")
print(f"  Sign challenge:        {avg_sign:.4f} ms")
print(f"  HA verify challenge x2:{2*avg_verify:.4f} ms")
print(f"  Sign submission:       {avg_sign:.4f} ms")
print(f"  Contract verify:       {avg_verify:.4f} ms")
total_new = 3*avg_sign + 5*avg_verify
print(f"  TOTAL NEW OVERHEAD:    {total_new:.4f} ms")
print()
print(f"Old pipeline total:      87.62 ms")
print(f"New pipeline total:      {87.62 + total_new:.2f} ms")
print(f"Overhead percentage:     {total_new/87.62*100:.1f}%")
