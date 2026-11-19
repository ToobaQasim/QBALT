'use strict';

const { WorkloadModuleBase } = require('@hyperledger/caliper-core');

class ReadTransactionWorkload extends WorkloadModuleBase {
    constructor() {
        super();
        this.txIndex = 0;
        this.storedHashes = [];
        this.workerIndex = 0;
        this.roundArguments = {};
    }

    async initializeWorkloadModule(
        workerIndex, totalWorkers, roundIndex,
        roundArguments, sutAdapter, sutContext
    ) {
        await super.initializeWorkloadModule(
            workerIndex, totalWorkers, roundIndex,
            roundArguments, sutAdapter, sutContext
        );
        this.workerIndex = workerIndex;
        this.roundArguments = roundArguments;
        const numBlocks = roundArguments.numBlocks || 20;
        const numPatients = roundArguments.numPatients || 10;

        // Register device for this worker
        const deviceId = `IoMT_Read_W${this.workerIndex}`;
        try {
            await this.sutAdapter.sendRequests({
                contractId: 'iomt',
                contractFunction: 'RegisterDevice',
                contractArguments: [deviceId, `mldsa65_pk_read_${this.workerIndex}`],
                timeout: 30
            });
        } catch(e) {}

        // Seed transactions so we have blocks to read
        const blocksPerWorker = Math.ceil(numBlocks / totalWorkers);
        const startIdx = workerIndex * blocksPerWorker;
        const endIdx = Math.min(startIdx + blocksPerWorker, numBlocks);

        for (let i = startIdx; i < endIdx; i++) {
            const h = `read_seed_w${this.workerIndex}_b${i}_${Date.now()}`;

            // Create realistic per_record with numPatients per block
            // As system scales, each aggregate block holds more patients
            const perRecord = [];
            for (let p = 0; p < numPatients; p++) {
                perRecord.push({
                    patient_id: `seed_p${i}_${p}`,
                    w_star: Array(256).fill(0).map(() => Math.floor(Math.random() * 8380417)),
                    c_star: Array(256).fill(0).map(() => Math.floor(Math.random() * 8380417)),
                    Ci_hex: `ci_seed_${i}_${p}`,
                    TS: String(Math.floor(Date.now() / 1000)),
                    L_i: Array(256).fill(0).map(() => Math.floor(Math.random() * 8380417))
                });
            }

            const txData = JSON.stringify({
                h: h,
                sigma_agg: Array(256).fill(0).map(() => Math.floor(Math.random() * 8380417)),
                c_agg: Array(256).fill(0).map(() => Math.floor(Math.random() * 8380417)),
                w_agg: Array(256).fill(0).map(() => Math.floor(Math.random() * 8380417)),
                mldsa_sig: `sig_seed_${i}`,
                device_id: deviceId,
                num_patients: numPatients,
                timestamp: Math.floor(Date.now() / 1000),
                per_record: perRecord
            });

            try {
                await this.sutAdapter.sendRequests({
                    contractId: 'iomt',
                    contractFunction: 'SubmitTransaction',
                    contractArguments: [txData],
                    timeout: 120
                });
                this.storedHashes.push(h);
            } catch(e) {
                console.log(`Worker ${this.workerIndex}: Failed to seed block ${i}: ${e.message}`);
            }
        }

        console.log(`Worker ${this.workerIndex}: Seeded ${this.storedHashes.length} blocks (${numPatients} patients each) for reading`);
    }

    async submitTransaction() {
        const idx = this.txIndex % this.storedHashes.length;
        const h = this.storedHashes[idx];
        this.txIndex++;

        const request = {
            contractId: 'iomt',
            contractFunction: 'GetTransaction',
            contractArguments: [h],
            readOnly: true,
            timeout: 30
        };

        await this.sutAdapter.sendRequests(request);
    }
}

function createWorkloadModule() {
    return new ReadTransactionWorkload();
}

module.exports.createWorkloadModule = createWorkloadModule;
