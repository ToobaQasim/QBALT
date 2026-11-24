'use strict';

const { Contract } = require('fabric-contract-api');
const crypto = require('crypto');

class IoMTContract extends Contract {

    async InitLedger(ctx) {
        console.log('IoMT Ledger initialized');
    }

    // Register an IoMT device with its ML-DSA public key
    async RegisterDevice(ctx, deviceId, publicKey) {
        const device = {
            device_id: deviceId,
            public_key: publicKey,
            status: 'active',
            registered_at: ctx.stub.getTxTimestamp().seconds.toString()
        };
        await ctx.stub.putState(deviceId, Buffer.from(JSON.stringify(device)));
        return JSON.stringify({ success: true, device_id: deviceId });
    }

    // Verify device identity against blockchain registry
    async VerifyDevice(ctx, deviceId) {
        const deviceBytes = await ctx.stub.getState(deviceId);
        if (!deviceBytes || deviceBytes.length === 0) {
            return JSON.stringify({ success: false, error: 'Device not found' });
        }
        return JSON.stringify({
            success: true,
            ...JSON.parse(deviceBytes.toString())
        });
    }

    // Submit aggregate transaction with full verification
    // Stores: h, sigma_agg, c_agg, w_agg, per-record (w_k*, C_k, PID_k, TS_k, L_k)
    async SubmitTransaction(ctx, transactionData) {
        const tx = JSON.parse(transactionData);
        const txId = ctx.stub.getTxID();

        // Step 1: Verify device is registered and active
        const deviceBytes = await ctx.stub.getState(tx.device_id);
        if (!deviceBytes || deviceBytes.length === 0) {
            return JSON.stringify({
                success: false,
                error: 'Device not registered'
            });
        }
        const device = JSON.parse(deviceBytes.toString());
        if (device.status !== 'active') {
            return JSON.stringify({
                success: false,
                error: 'Device revoked'
            });
        }

        // Step 2: Timestamp freshness check
        const TX_WINDOW = 300;
        const blockTime = parseInt(ctx.stub.getTxTimestamp().seconds.toString());
        const txTime = parseFloat(tx.timestamp);
        if (Math.abs(blockTime - txTime) > TX_WINDOW) {
            return JSON.stringify({
                success: false,
                error: 'Transaction timestamp expired'
            });
        }

        // Step 3: Hash integrity verification
        const hashInput = JSON.stringify(tx.sigma_agg) +
                          JSON.stringify(tx.w_agg) +
                          JSON.stringify(tx.c_agg);
        const computedHash = crypto.createHash('sha256')
                                   .update(hashInput)
                                   .digest('hex');
        if (computedHash !== tx.h) {
            return JSON.stringify({
                success: false,
                error: 'Hash integrity check failed'
            });
        }

        // Step 4: Check per-record linkability (replay prevention)
        // Each L_i must be unique — if seen before, it is a replay
        const perRecord = tx.per_record || [];
        const seenLinks = new Set();
        for (const rec of perRecord) {
            if (rec.L_i) {
                const liHash = crypto.createHash('sha256')
                                     .update(JSON.stringify(rec.L_i))
                                     .digest('hex');
                const linkKey = `LINK_${liHash}`;
                const existing = await ctx.stub.getState(linkKey);
                if (existing && existing.length > 0) {
                    return JSON.stringify({
                        success: false,
                        error: `Replay detected for patient ${rec.patient_id}`
                    });
                }
                seenLinks.add(linkKey);
            }
        }

        // Step 5: Store linkability tokens to prevent future replays
        for (const linkKey of seenLinks) {
            await ctx.stub.putState(
                linkKey,
                Buffer.from(JSON.stringify({ tx_id: txId, ts: tx.timestamp }))
            );
        }

        // Step 6: Store aggregate transaction with full data
        const record = {
            tx_id: txId,
            h: tx.h,
            device_id: tx.device_id,
            num_patients: tx.num_patients,
            // Aggregate signature data
            sigma_agg: tx.sigma_agg,
            c_agg: tx.c_agg,
            w_agg: tx.w_agg,
            // ML-DSA signature on submission
            mldsa_sig: tx.mldsa_sig || null,
            // Per-record data: w_k*, C_k, PID_k, TS_k, L_k
            per_record: perRecord.map(rec => ({
                patient_id: rec.patient_id,
                w_star: rec.w_star,
                c_star: rec.c_star,
                Ci_hex: rec.Ci_hex,
                TS: rec.TS || rec.TSu,
                L_i: rec.L_i
            })),
            timestamp: tx.timestamp,
            submitted_at: ctx.stub.getTxTimestamp().seconds.toString(),
            status: 'verified'
        };

        // Store with key = h so GET /transaction/{h} works
        await ctx.stub.putState(
            tx.h,
            Buffer.from(JSON.stringify(record))
        );

        return JSON.stringify({
            success: true,
            tx_id: txId,
            message: `Aggregate of ${tx.num_patients} patients stored`,
            hash_verified: true,
            per_record_stored: perRecord.length,
            submitted_at: record.submitted_at
        });
    }

    // Retrieve a stored transaction by hash
    async GetTransaction(ctx, txKey) {
        const txBytes = await ctx.stub.getState(txKey);
        if (!txBytes || txBytes.length === 0) {
            return JSON.stringify({ success: false, error: 'Transaction not found' });
        }
        return txBytes.toString();
    }

    // Revoke a device
    async RevokeDevice(ctx, deviceId) {
        const deviceBytes = await ctx.stub.getState(deviceId);
        if (!deviceBytes || deviceBytes.length === 0) {
            return JSON.stringify({ success: false, error: 'Device not found' });
        }
        const device = JSON.parse(deviceBytes.toString());
        device.status = 'revoked';
        device.revoked_at = new Date().toISOString();
        await ctx.stub.putState(deviceId, Buffer.from(JSON.stringify(device)));
        return JSON.stringify({ success: true, device_id: deviceId, status: 'revoked' });
    }
}

module.exports = IoMTContract;
