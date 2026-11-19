'use strict';

const { WorkloadModuleBase } = require('@hyperledger/caliper-core');

class SubmitTransactionWorkload extends WorkloadModuleBase {
    constructor() {
        super();
        this.txIndex = 0;
        this.numPatients = 10;
        this.workerIndex = 0;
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
        this.numPatients = roundArguments.numPatients || 10;

        // Register this worker's device (chaincode v7.0: 2 args only)
        const deviceId = `IoMT_Caliper_W${this.workerIndex}`;
        try {
            const registerRequest = {
                contractId: 'iomt',
                contractFunction: 'RegisterDevice',
                contractArguments: [
                    deviceId,
                    `mldsa65_pk_worker_${this.workerIndex}`
                ],
                timeout: 30
            };
            await this.sutAdapter.sendRequests(registerRequest);
        } catch(e) {
            // device may already be registered from previous round
        }
    }

    async submitTransaction() {
        this.txIndex++;

        const now = Date.now();
        const rand = Math.floor(Math.random() * 999999999);
        const uniqueHash = `h_w${this.workerIndex}_t${this.txIndex}_${now}_${rand}`;

        // Build per_record array matching chaincode v7.0 format
        const perRecord = [];
        for (let i = 0; i < this.numPatients; i++) {
            // w_star: 256 elements (matches real ML-DSA-65 parameters)
            const wStar = Array(256).fill(0).map(
                () => Math.floor(Math.random() * 8380417)
            );
            // c_star: 256 elements
            const cStar = Array(256).fill(0).map(
                () => Math.floor(Math.random() * 8380417)
            );
            // L_i: 256 elements (linkability parameter)
            const Li = Array(256).fill(0).map(
                () => Math.floor(Math.random() * 8380417)
            );

            perRecord.push({
                patient_id: `P_w${this.workerIndex}_tx${this.txIndex}_${i}`,
                w_star: wStar,
                c_star: cStar,
                Ci_hex: `ci_${this.workerIndex}_${this.txIndex}_${i}_${rand.toString(16)}`,
                TS: String(Math.floor(now / 1000)),
                L_i: Li
            });
        }

        // sigma_agg: 256 elements
        const sigmaAgg = Array(256).fill(0).map(
            () => Math.floor(Math.random() * 8380417)
        );
        // c_agg: 256 elements
        const cAgg = Array(256).fill(0).map(
            () => Math.floor(Math.random() * 8380417)
        );
        // w_agg: 256 elements
        const wAgg = Array(256).fill(0).map(
            () => Math.floor(Math.random() * 8380417)
        );

        const transactionData = JSON.stringify({
            h: uniqueHash,
            sigma_agg: sigmaAgg,
            c_agg: cAgg,
            w_agg: wAgg,
            mldsa_sig: `mldsa_sig_${this.workerIndex}_${this.txIndex}`,
            device_id: `IoMT_Caliper_W${this.workerIndex}`,
            num_patients: this.numPatients,
            timestamp: Math.floor(now / 1000),
            per_record: perRecord
        });

        const request = {
            contractId: 'iomt',
            contractFunction: 'SubmitTransaction',
            contractArguments: [transactionData],
            timeout: 120
        };

        await this.sutAdapter.sendRequests(request);
    }
}

function createWorkloadModule() {
    return new SubmitTransactionWorkload();
}

module.exports.createWorkloadModule = createWorkloadModule;
