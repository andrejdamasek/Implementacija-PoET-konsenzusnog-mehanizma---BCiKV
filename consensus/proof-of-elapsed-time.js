const crypto = require('crypto');
const SHA256 = require('crypto-js/sha256');

/**
 * Implementation of Proof of Elapsed Time (PoET) consensus
 * with simulated Trusted Execution Environment (TEE / verified hardware).
 *
 * Example of PoET in real world: Hyperledger Sawtooth (Intel SGX)
 */
class ProofOfElapsedTime {
    constructor(block = null, minWaitMs = 200, maxWaitMs = 2000) {
        this.block = block;
        this.minWaitMs = minWaitMs;
        this.maxWaitMs = maxWaitMs;

        // List of all nodes attempting to join the network
        this.nodes = [];

        // Simulated Hardware Attestation Registry (e.g., Intel Attestation Service)
        // Maps verified nodeAddress -> { enclaveId, secretKey }
        this.trustedHardwareRegistry = new Map();
    }

    /**
     * Registers a node in the network.
     * Only nodes with verified hardware (TEE) receive an enclave ID and secret key.
     */
    registerNode(nodeAddress, hasVerifiedHardware = true) {
        const nodeInfo = {
            address: nodeAddress,
            hasVerifiedHardware: hasVerifiedHardware
        };
        this.nodes.push(nodeInfo);

        if (hasVerifiedHardware) {
            const enclaveId = 'TEE-' + crypto.randomBytes(4).toString('hex').toUpperCase();
            const secretKey = crypto.randomBytes(32).toString('hex');
            this.trustedHardwareRegistry.set(nodeAddress, { enclaveId, secretKey });
            console.log(`[ATTESTED] ${nodeAddress} verified with trusted hardware (${enclaveId})`);
        } else {
            console.log(`[UNVERIFIED] ${nodeAddress} does NOT have verified hardware.`);
        }
    }

    /**
     * Checks whether a node possesses verified/attested hardware.
     */
    isTrustedHardware(nodeAddress) {
        return this.trustedHardwareRegistry.has(nodeAddress);
    }

    /**
     * Generates a random wait time (in ms) inside the simulated TEE.
     */
    generateRandomWaitTime() {
        return Math.floor(
            Math.random() * (this.maxWaitMs - this.minWaitMs + 1) + this.minWaitMs
        );
    }

    /**
     * Signs a wait certificate payload using the node's hardware enclave secret key.
     */
    signPayload(nodeAddress, payload) {
        const enclave = this.trustedHardwareRegistry.get(nodeAddress);
        if (!enclave) {
            throw new Error(`Node ${nodeAddress} does not have verified hardware.`);
        }
        return crypto
            .createHmac('sha256', enclave.secretKey)
            .update(JSON.stringify(payload))
            .digest('hex');
    }

    /**
     * Runs one PoET consensus round:
     * 1. Rejects nodes without verified hardware.
     * 2. Assigns each verified node a random wait time from its TEE.
     * 3. Selects the node with the shortest wait time and waits for that duration.
     * 4. Issues a signed Wait Certificate bound to previousHash.
     */
    async selectWinner(previousHash) {
        const candidates = [];

        for (const node of this.nodes) {
            if (!this.isTrustedHardware(node.address)) {
                console.log(`  [REJECTED] ${node.address} excluded (no verified hardware).`);
                continue;
            }

            const waitTime = this.generateRandomWaitTime();
            candidates.push({
                validator: node.address,
                waitTime: waitTime
            });
            console.log(`  [TEE TIMER] ${node.address} assigned wait time: ${waitTime} ms`);
        }

        if (candidates.length === 0) {
            throw new Error('No nodes with verified hardware available for PoET consensus.');
        }

        // Node with the shortest elapsed wait time wins the round
        candidates.sort((a, b) => a.waitTime - b.waitTime);
        const winner = candidates[0];

        console.log(`  [WAITING] ${winner.validator} waiting ${winner.waitTime} ms...`);
        await new Promise((resolve) => setTimeout(resolve, winner.waitTime));

        const enclave = this.trustedHardwareRegistry.get(winner.validator);
        const payload = {
            validator: winner.validator,
            enclaveId: enclave.enclaveId,
            previousHash: previousHash,
            waitTime: winner.waitTime,
            timestamp: Date.now()
        };

        const signature = this.signPayload(winner.validator, payload);

        return {
            validator: winner.validator,
            waitTime: winner.waitTime,
            waitCertificate: {
                payload: payload,
                signature: signature
            }
        };
    }

    /**
     * Verifies that a Wait Certificate was produced by verified hardware,
     * matches the block's metadata and previousHash, and has a valid signature.
     */
    verifyWaitCertificate(waitCertificate, expectedPreviousHash, expectedValidator = null, expectedWaitTime = null) {
        if (!waitCertificate || !waitCertificate.payload || !waitCertificate.signature) {
            return false;
        }

        const { validator, enclaveId, previousHash, waitTime } = waitCertificate.payload;

        // 1. Hardware attestation check
        if (!this.isTrustedHardware(validator)) {
            return false;
        }

        const enclave = this.trustedHardwareRegistry.get(validator);
        if (enclave.enclaveId !== enclaveId) {
            return false;
        }

        // 2. Bind check against block and chain
        if (previousHash !== expectedPreviousHash) {
            return false;
        }
        if (expectedValidator !== null && validator !== expectedValidator) {
            return false;
        }
        if (expectedWaitTime !== null && waitTime !== expectedWaitTime) {
            return false;
        }

        // 3. Valid wait time bounds check
        if (typeof waitTime !== 'number' || waitTime < this.minWaitMs || waitTime > this.maxWaitMs) {
            return false;
        }

        // 4. Cryptographic signature verification
        const expectedSignature = this.signPayload(validator, waitCertificate.payload);
        const providedBuffer = Buffer.from(waitCertificate.signature, 'hex');
        const expectedBuffer = Buffer.from(expectedSignature, 'hex');

        if (providedBuffer.length !== expectedBuffer.length) {
            return false;
        }

        return crypto.timingSafeEqual(expectedBuffer, providedBuffer);
    }

    /**
     * Calculates block hash including PoET validator, waitTime, and waitCertificate.
     */
    calculateHash() {
        return SHA256(
            this.block.previousHash +
            this.block.timestamp +
            JSON.stringify(this.block.transactions) +
            this.block.validator +
            this.block.waitTime +
            JSON.stringify(this.block.waitCertificate)
        ).toString();
    }

    /**
     * Finalizes the block hash.
     */
    generateBlock() {
        this.block.hash = this.calculateHash();
        console.log('Block created by: ' + this.block.validator + ' (wait: ' + this.block.waitTime + ' ms)');
        return this.block;
    }
}

module.exports = ProofOfElapsedTime;