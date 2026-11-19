# QBALT: Quantum-Safe Blind Aggregate Lattice Threshold Signatures for Blockchain-Enabled IoMT

A post-quantum cryptographic framework for securing Internet of Medical Things (IoMT) data using lattice-based blind aggregate threshold signatures integrated with Hyperledger Fabric blockchain.

## Overview

QBALT implements a complete pipeline for privacy-preserving medical data authentication:

1. **System Initialization** — Generate lattice parameters (Module-LWE/Module-SIS, q=8,380,417, n=256)
2. **Health Authority (HA) Key Generation** — Threshold key generation with (t,N) secret sharing and pairwise masks
3. **User Key Generation & Registration** — Pseudonym-based identity with ML-DSA-65 device authentication
4. **Data Blinding** — Patient data blinding with random polynomials for privacy preservation
5. **Threshold Signing** — Distributed signing across t-of-N HA nodes via HTTP
6. **Signature Aggregation** — Aggregate K patient signatures into a single compact signature with tagged coefficients
7. **Blockchain Storage** — Submit aggregate transactions to Hyperledger Fabric with linkability detection

## Project Structure

```
QBALT_repo/
├── crypto/                          # Core cryptographic protocol
│   ├── phase_init.py                # Phase A: System initialization (lattice params, matrix A)
│   ├── phase_b_ha_keygen.py         # Phase B: HA threshold key generation
│   ├── phase_c_user_keygen.py       # Phase C: User key generation & registration
│   ├── phase1_registration.py       # Phase D: IoMT device registration (ML-DSA-65)
│   ├── phase_e_blind.py             # Phase E: Data blinding & threshold signing
│   ├── phase2.py                    # Data preparation pipeline with compression
│   ├── phase_g_aggregate.py         # Phase G: Aggregate signature generation
│   ├── register_device.py           # Blockchain device registration helper
│   ├── submit_to_blockchain.py      # Submit aggregate transaction to blockchain
│   └── test_pqc.py                  # ML-DSA algorithm test script
│
├── benchmarks/                      # Performance benchmarking scripts
│   ├── computation_cost_benchmark_v3.py  # Full computation cost benchmark (all phases)
│   ├── threshold_benchmark.py       # Threshold (t,N) configuration benchmark
│   ├── blockchain_benchmark.py      # Blockchain transaction + read latency benchmark
│   ├── read_latency_benchmark.py    # Read latency vs number of blocks
│   ├── measure_mldsa_overhead.py    # ML-DSA-65 overhead measurement
│   └── measure_mlwe_keygen_verify.py # Custom MLWE keygen/verify timing
│
├── blockchain/                      # Hyperledger Fabric blockchain components
│   ├── chaincode/                   # Smart contract (Node.js)
│   │   ├── lib/iomtContract.js      # IoMT smart contract (RegisterDevice, SubmitTransaction, etc.)
│   │   ├── index.js                 # Chaincode entry point
│   │   └── package.json             # Chaincode dependencies
│   ├── caliper/                     # Hyperledger Caliper benchmarking
│   │   ├── benchmarkConfig.yaml     # Benchmark test rounds configuration
│   │   ├── networkConfig.yaml       # Fabric network connection profile
│   │   ├── package.json             # Caliper dependencies
│   │   └── workload/                # Caliper workload modules
│   │       ├── submitTransaction.js # Submit aggregate transaction workload
│   │       ├── readTransaction.js   # Read transaction workload
│   │       └── registerDevice.js    # Device registration workload
│   └── network/                     # Fabric network configuration
│       └── network.config           # Network parameters (channel, DB, crypto)
│
├── figures/                         # Paper figure generation scripts
│   ├── fig1_tx_latency_final.py     # Transaction latency comparison chart
│   ├── fig_computation_cost_1.py    # Computation cost bar chart
│   ├── fig_read_latency.py          # Read latency comparison chart
│   ├── fig_storage.py               # Storage comparison (with/without aggregation)
│   └── fig_threshold.py             # Threshold benchmark chart
│
├── data/                            # Data files
│   ├── patients_data_with_alerts.xlsx  # Sample patient dataset (10 patients)
│   ├── keys/                        # Generated cryptographic keys
│   │   ├── system_init.json         # System parameters and matrix A
│   │   ├── ha_keys.json             # Health Authority keys
│   │   ├── user_keys.json           # User keys and pseudonyms
│   │   └── device_keys.json         # ML-DSA-65 device keys
│   └── results/                     # Benchmark result outputs
│       ├── computation_cost_results_v3.json
│       ├── threshold_results.json
│       ├── blockchain_benchmark_results.json
│       ├── read_latency_results.json
│       └── registration_record.json
│
└── extra/                           # Archived/auxiliary files (not part of main pipeline)
```

## Software Requirements

### Python Environment (Cryptographic Protocol & Benchmarks)

- **Python** 3.9 or higher
- **liboqs** — Open Quantum Safe library (C library, must be installed system-wide)
- **oqs-python** (`liboqs-python`) — Python bindings for liboqs

```bash
# Install liboqs (Ubuntu/Debian)
sudo apt-get install cmake gcc g++ libssl-dev
git clone https://github.com/open-quantum-safe/liboqs.git
cd liboqs && mkdir build && cd build
cmake -DCMAKE_INSTALL_PREFIX=/usr/local ..
make -j$(nproc) && sudo make install

# Install Python dependencies
pip install numpy pandas openpyxl oqs matplotlib
pip install liboqs-python
```

### Raspberry Pi 4 (IoMT Edge Gateway)

The threshold signing nodes run on Raspberry Pi 4 devices:

- **Raspberry Pi 4** (4GB+ RAM recommended)
- **Raspberry Pi OS** (64-bit)
- Same Python dependencies as above
- Flask (`pip install flask`) for threshold signing HTTP endpoints

### Hyperledger Fabric (Blockchain)

- **Docker** and **Docker Compose**
- **Node.js** 18+ and npm
- **Hyperledger Fabric** 2.5.x
- **Hyperledger Caliper** 0.5.x (for benchmarking)

```bash
# Install Fabric samples and binaries (run in WSL/Ubuntu)
curl -sSLO https://raw.githubusercontent.com/hyperledger/fabric/main/scripts/install-fabric.sh
chmod +x install-fabric.sh
./install-fabric.sh

# Start the test network
cd fabric-samples/test-network
./network.sh up createChannel -c mychannel -ca

# Deploy the QBALT chaincode
./network.sh deployCC -ccn iomt -ccp /path/to/QBALT_repo/blockchain/chaincode -ccl node

# Install Caliper dependencies
cd /path/to/QBALT_repo/blockchain/caliper
npm install
```

### Figure Generation

- **matplotlib** (`pip install matplotlib`)

## How to Run

### 1. System Initialization

Generates lattice parameters, matrix A, and system-wide constants.

```bash
cd crypto
python phase_init.py
```

**Output:** `data/keys/system_init.json`

### 2. Health Authority Key Generation

Generates HA threshold key shares with (t,N) = (2,3) configuration.

```bash
python phase_b_ha_keygen.py
```

**Output:** `data/keys/ha_keys.json`

### 3. User Key Generation & Registration

Generates user key pairs and pseudonyms (PID).

```bash
python phase_c_user_keygen.py
```

**Output:** `data/keys/user_keys.json`

### 4. IoMT Device Registration

Registers IoMT devices using ML-DSA-65 signatures.

```bash
python phase1_registration.py
```

**Output:** `data/keys/device_keys.json`, `data/results/registration_record.json`

### 5. Data Collection, Blinding & Threshold Signing

Reads patient data, blinds it, and obtains threshold partial signatures from HA nodes.

```bash
# Start threshold signing servers on Raspberry Pi nodes first:
# On each Pi: python phase_e_blind.py --server --node-id <0|1|2> --port <5001|5002|5003>

python phase_e_blind.py
```

**Output:** Blinded commitments and partial signatures for each patient record.

### 6. Data Preparation

Prepares and compresses data for blockchain submission.

```bash
python phase2.py
```

### 7. Aggregate Signature Generation

Aggregates K individual patient signatures into a single compact aggregate signature.

```bash
python phase_g_aggregate.py
```

**Output:** Aggregate signature (sigma_agg, c_agg, w_agg) and per-record linkability parameters.

### 8. Blockchain Submission

Registers the IoMT device and submits the aggregate transaction to Hyperledger Fabric.

```bash
python register_device.py
python submit_to_blockchain.py
```

### 9. Run Benchmarks

```bash
cd benchmarks

# Full computation cost benchmark (all protocol phases)
python computation_cost_benchmark_v3.py

# Threshold (t,N) configuration benchmark
python threshold_benchmark.py

# Blockchain performance benchmark (requires running Fabric network)
python blockchain_benchmark.py

# Read latency benchmark
python read_latency_benchmark.py
```

**Output:** Results saved to `data/results/` as JSON files.

### 10. Run Caliper Benchmarks

```bash
cd blockchain/caliper
npm install
npx caliper launch manager \
  --caliper-workspace . \
  --caliper-benchconfig benchmarkConfig.yaml \
  --caliper-networkconfig networkConfig.yaml
```

**Output:** HTML report with throughput, latency, and resource utilization metrics.

### 11. Generate Figures

```bash
cd figures

python fig_computation_cost_1.py      # Computation cost comparison
python fig1_tx_latency_final.py       # Transaction latency comparison
python fig_read_latency.py            # Read latency comparison
python fig_storage.py                 # Storage overhead comparison
python fig_threshold.py               # Threshold configuration comparison
```

**Output:** PDF/PNG figures for the paper.

## Key Parameters

| Parameter | Value | Description |
|-----------|-------|-------------|
| q | 8,380,417 | Modulus (ML-DSA-65 compatible) |
| n | 256 | Polynomial degree |
| m | 512 | Extended dimension |
| beta | 1,000 | Norm bound for signatures |
| (t, N) | (2, 3) | Threshold configuration |
| Hash | SHAKE-256 | Hash function for H1, H2 |

## Performance (Raspberry Pi 4)

| Operation | Time (ms) |
|-----------|-----------|
| KeyGen | 0.46 |
| Signing | 4.12 |
| Aggregation | 3.78 |
| Verification | 10.38 |
| **Total** | **18.74** |

## Network Setup

The blockchain network uses Hyperledger Fabric test-network running in WSL (Ubuntu on Windows):

- **2 Organizations** (Org1, Org2) with 1 peer each
- **1 Orderer** (Raft consensus)
- **LevelDB** state database
- **Channel:** mychannel
- **Chaincode:** iomt (Node.js)

## License

This project is part of academic research. All rights reserved.
