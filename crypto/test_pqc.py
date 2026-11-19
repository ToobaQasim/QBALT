import oqs
import time

print("Testing ML-DSA (Dilithium) on Raspberry Pi...\n")

# Key generation
start = time.time()
signer = oqs.Signature("ML-DSA-65")
public_key = signer.generate_keypair()
keygen_time = (time.time() - start) * 1000

# Signing
message = b"Patient data: SpO2=98, HR=72, Temp=36.6"
start = time.time()
signature = signer.sign(message)
sign_time = (time.time() - start) * 1000

# Verification
start = time.time()
verifier = oqs.Signature("ML-DSA-65")
is_valid = verifier.verify(message, signature, public_key)
verify_time = (time.time() - start) * 1000

print(f"Key generation time : {keygen_time:.2f} ms")
print(f"Signing time        : {sign_time:.2f} ms")
print(f"Verification time   : {verify_time:.2f} ms")
print(f"Public key size     : {len(public_key)} bytes")
print(f"Signature size      : {len(signature)} bytes")
print(f"Signature valid     : {is_valid}")
