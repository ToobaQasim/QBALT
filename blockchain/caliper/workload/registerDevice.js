'use strict';

const { WorkloadModuleBase } = require('@hyperledger/caliper-core');

class RegisterDeviceWorkload extends WorkloadModuleBase {
    constructor() {
        super();
        this.txIndex = 0;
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
    }

    async submitTransaction() {
        this.txIndex++;
        const deviceId = `IoMT_Device_W${this.workerIndex}_${this.txIndex}_${Date.now()}`;

        const request = {
            contractId: 'iomt',
            contractFunction: 'RegisterDevice',
            contractArguments: [
                deviceId,
                `pk_${deviceId}`,
                JSON.stringify([1, 2, 3]),
                String(Math.floor(Date.now() / 1000))
            ],
            timeout: 30
        };

        await this.sutAdapter.sendRequests(request);
    }
}

function createWorkloadModule() {
    return new RegisterDeviceWorkload();
}

module.exports.createWorkloadModule = createWorkloadModule;
