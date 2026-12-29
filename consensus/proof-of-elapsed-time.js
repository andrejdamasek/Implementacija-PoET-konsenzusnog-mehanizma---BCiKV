const SHA256 = require('crypto-js/sha256');
const {
    HardwareAuthority,
    TEEEnclave,
    verifyWaitCertificate
} = require('../src/VerifiedHardware.js');

/**
 * Proof of Elapsed Time (PoET) consensus engine modeled on Hyperledger Sawtooth:
 * - ECDSA P-256 TEE hardware attestation via HardwareAuthority
 * - Exponential wait timer scaled by active verified population (localMean = targetBlockTime * N)
 * - Cryptographic WaitCertificate verification
 * - Statistical z-test anomaly detection & quarantine
 * - Configurable c-test cooldown window
 */
class ProofOfElapsedTime {
    constructor(block = null, options = {}) {
        const opts = (options && typeof options === 'object') ? options : {};

        this.block = block;
        this.targetBlockTimeMs = opts.targetBlockTimeMs !== undefined ? opts.targetBlockTimeMs : 5000;
        this.minWaitMs = opts.minWaitMs !== undefined ? opts.minWaitMs : 500;
        this.maxWaitMs = opts.maxWaitMs !== undefined ? opts.maxWaitMs : 60000;
        this.zTestMax = opts.zTestMax !== undefined ? opts.zTestMax : 3.0;
        this.zTestMinBlocks = opts.zTestMinBlocks !== undefined ? opts.zTestMinBlocks : 10;
        this.cTestCooldownBlocks = opts.cTestCooldownBlocks !== undefined ? opts.cTestCooldownBlocks : 0;
        this.hardwareAuthority = opts.hardwareAuthority || new HardwareAuthority();

        // nodeAddress -> { address, enclave, stats }
        this.nodes = new Map();
        this.totalRounds = 0;
        this.lastBlockHeight = 0;
    }

    /**
     * Registers a node with hardware profile options or legacy boolean verified flag.
     */
    registerNode(nodeAddress, hardwareOptions = {}) {
        const opts = typeof hardwareOptions === 'boolean'
            ? { verified: hardwareOptions }
            : (hardwareOptions || {});

        const verified = opts.verified !== undefined ? Boolean(opts.verified) : true;
        const enclaveOptions = {
            nodeAddress,
            verified,
            hardwareModel: opts.hardwareModel || (verified ? 'Intel SGX v2' : 'Unverified Commodity CPU'),
            compromised: Boolean(opts.compromised),
            timerBiasFactor: opts.timerBiasFactor !== undefined ? opts.timerBiasFactor : 1.0,
            hardwareAuthority: this.hardwareAuthority
        };

        if (opts.enclaveId !== undefined) {
            enclaveOptions.enclaveId = opts.enclaveId;
        }
        if (opts.mrenclave !== undefined) {
            enclaveOptions.mrenclave = opts.mrenclave;
        }
        if (Object.prototype.hasOwnProperty.call(opts, 'attestationCertificate')) {
            enclaveOptions.attestationCertificate = opts.attestationCertificate;
        }

        const enclave = new TEEEnclave(enclaveOptions);
        this.nodes.set(nodeAddress, {
            address: nodeAddress,
            enclave,
            stats: {
                wins: 0,
                roundsParticipated: 0,
                lastWonHeight: null,
                quarantined: false,
                quarantineReason: null
            }
        });

        return enclave;
    }

    getNode(nodeAddress) {
        return this.nodes.get(nodeAddress) || null;
    }

    getEnclave(nodeAddress) {
        const node = this.nodes.get(nodeAddress);
        return node ? node.enclave : null;
    }

    getActiveVerifiedNodes() {
        const active = [];
        for (const node of this.nodes.values()) {
            if (
                node.enclave.verified &&
                !node.stats.quarantined &&
                !this.hardwareAuthority.isRevoked(node.enclave.enclaveId)
            ) {
                active.push(node);
            }
        }
        return active;
    }

    /**
     * Hyperledger Sawtooth local mean wait time formula:
     * localMean = targetBlockTimeMs * activeVerifiedCount
     * so E[min(W_1, ..., W_N)] = targetBlockTimeMs.
     */
    getLocalMeanWaitTime() {
        const activeCount = this.getActiveVerifiedNodes().length;
        if (activeCount === 0) {
            return 0;
        }
        return this.targetBlockTimeMs * activeCount;
    }

    quarantineNode(nodeAddress, reason = 'Flagged by PoET security checks') {
        const node = this.nodes.get(nodeAddress);
        if (!node) {
            return false;
        }
        node.stats.quarantined = true;
        node.stats.quarantineReason = reason;
        return true;
    }

    isQuarantined(nodeAddress) {
        const node = this.nodes.get(nodeAddress);
        return Boolean(node && node.stats.quarantined);
    }

    /**
     * Evaluates the Sawtooth z-test for a validator:
     * z = (wins - n*p) / sqrt(n*p*(1 - p)), where p = 1 / activeVerifiedCount.
     */
    evaluateZTest(validatorAddress) {
        const node = this.nodes.get(validatorAddress);
        if (!node) {
            return {
                zScore: 0,
                wins: 0,
                expectedWins: 0,
                totalRounds: 0,
                flagged: false,
                quarantined: false
            };
        }

        const activeCount = this.getActiveVerifiedNodes().length;
        const wins = node.stats.wins;
        const totalRounds = node.stats.roundsParticipated;
        const quarantined = Boolean(node.stats.quarantined);

        // If evaluating an already-quarantined verified node, keep its original pool denominator
        // when activeCount would otherwise drop to 0 or 1.
        const effectivePool = (quarantined && node.enclave.verified && !this.hardwareAuthority.isRevoked(node.enclave.enclaveId))
            ? activeCount + 1
            : activeCount;

        if (totalRounds === 0 || effectivePool <= 1) {
            const p = effectivePool === 1 ? 1 : 0;
            return {
                zScore: 0,
                wins,
                expectedWins: totalRounds * p,
                totalRounds,
                flagged: false,
                quarantined
            };
        }

        const p = 1 / effectivePool;
        const expectedWins = totalRounds * p;
        const variance = totalRounds * p * (1 - p);
        const zScore = variance > 0 ? (wins - expectedWins) / Math.sqrt(variance) : 0;
        const flagged = totalRounds >= this.zTestMinBlocks && zScore > this.zTestMax;

        return {
            zScore,
            wins,
            expectedWins,
            totalRounds,
            flagged,
            quarantined
        };
    }

    /**
     * Evaluates the Sawtooth c-test cooldown window for a validator.
     */
    evaluateCTest(validatorAddress, currentBlockHeight) {
        const node = this.nodes.get(validatorAddress);
        const lastWonHeight = node ? node.stats.lastWonHeight : null;

        if (this.cTestCooldownBlocks <= 0) {
            return {
                passed: true,
                reason: 'Cooldown check disabled',
                lastWonHeight,
                blocksSinceLastWin: lastWonHeight === null ? null : currentBlockHeight - lastWonHeight
            };
        }

        if (lastWonHeight === null) {
            return {
                passed: true,
                reason: 'Validator has no prior wins',
                lastWonHeight: null,
                blocksSinceLastWin: null
            };
        }

        const blocksSinceLastWin = currentBlockHeight - lastWonHeight;
        const passed = blocksSinceLastWin > this.cTestCooldownBlocks;

        return {
            passed,
            reason: passed
                ? `Cooldown satisfied (${blocksSinceLastWin} > ${this.cTestCooldownBlocks})`
                : `Validator in cooldown window (${blocksSinceLastWin} <= ${this.cTestCooldownBlocks} blocks since block ${lastWonHeight})`,
            lastWonHeight,
            blocksSinceLastWin
        };
    }

    /**
     * Validates a candidate block's WaitCertificate, hash, z-test, and c-test status.
     */
    validateCandidateBlock(block, expectedPrevHash, currentBlockHeight) {
        const certResult = verifyWaitCertificate(
            block ? block.waitCertificate : null,
            expectedPrevHash,
            this.hardwareAuthority,
            { minWaitMs: this.minWaitMs, maxWaitMs: this.maxWaitMs }
        );

        const validatorAddress = block ? block.validator : null;
        const validatorMatch = Boolean(
            block &&
            block.waitCertificate &&
            validatorAddress === block.waitCertificate.validatorAddress
        );

        let hashValid = true;
        if (block && block.hash) {
            const hasher = new ProofOfElapsedTime(block, { hardwareAuthority: this.hardwareAuthority });
            hashValid = block.hash === hasher.calculateHash();
        }

        const zResult = this.evaluateZTest(validatorAddress);
        const zTestPassed = !zResult.quarantined && !zResult.flagged;

        const cResult = this.evaluateCTest(validatorAddress, currentBlockHeight);
        const cTestPassed = cResult.passed;

        const valid = certResult.valid && validatorMatch && hashValid && zTestPassed && cTestPassed;

        let reason = 'Candidate block passed all PoET validation checks';
        if (!valid) {
            if (!certResult.valid) {
                reason = certResult.reason;
            } else if (!validatorMatch) {
                reason = 'Block validator does not match WaitCertificate validatorAddress';
            } else if (!hashValid) {
                reason = 'Block hash does not match calculated PoET hash';
            } else if (!zTestPassed) {
                reason = zResult.quarantined
                    ? `Validator ${validatorAddress} is quarantined`
                    : `Validator ${validatorAddress} failed z-test (z=${zResult.zScore.toFixed(2)} > ${this.zTestMax})`;
            } else if (!cTestPassed) {
                reason = cResult.reason;
            }
        }

        return {
            valid,
            reason,
            zScore: zResult.zScore,
            checks: {
                ...certResult.checks,
                validatorMatch,
                hashValid,
                zTestPassed,
                cTestPassed
            }
        };
    }

    /**
     * Runs a single PoET consensus round across all non-quarantined nodes.
     * Unverified and compromised nodes are allowed to submit bids so rejected
     * attempts and statistical detections are visibly recorded.
     */
    async runConsensusRound(previousBlockHash, blockDataHash, options = {}) {
        const simulatedClock = options.simulatedClock !== undefined ? Boolean(options.simulatedClock) : true;
        const clockScale = options.clockScale !== undefined ? options.clockScale : 1;
        const currentBlockHeight = options.currentBlockHeight !== undefined
            ? options.currentBlockHeight
            : this.lastBlockHeight + 1;
        const forgedBids = options.forgedBids || {};
        const elapsedOverrides = options.elapsedOverrides || {};

        const activeVerified = this.getActiveVerifiedNodes();
        const localMeanWaitTimeMs = this.getLocalMeanWaitTime();
        const timerMean = localMeanWaitTimeMs > 0 ? localMeanWaitTimeMs : this.targetBlockTimeMs;

        const bids = [];
        for (const node of this.nodes.values()) {
            if (node.stats.quarantined) {
                continue;
            }

            const timerOptions = {
                minWaitMs: this.minWaitMs,
                maxWaitMs: this.maxWaitMs
            };

            if (Object.prototype.hasOwnProperty.call(forgedBids, node.address)) {
                timerOptions.forgedWaitMs = forgedBids[node.address];
            } else if (!node.enclave.verified && options.unverifiedForgedWaitMs !== undefined) {
                timerOptions.forgedWaitMs = options.unverifiedForgedWaitMs;
            }

            const waitTimer = node.enclave.createWaitTimer(previousBlockHash, timerMean, timerOptions);
            bids.push({
                node,
                validatorAddress: node.address,
                enclaveId: node.enclave.enclaveId,
                hardwareModel: node.enclave.hardwareModel,
                verified: node.enclave.verified,
                compromised: node.enclave.compromised,
                waitDurationMs: waitTimer.waitDurationMs,
                waitTimer
            });
        }

        bids.sort((a, b) => a.waitDurationMs - b.waitDurationMs);

        const rejectedBids = [];
        let winnerBid = null;
        let winnerCert = null;

        for (const bid of bids) {
            const elapsedMs = Object.prototype.hasOwnProperty.call(elapsedOverrides, bid.validatorAddress)
                ? elapsedOverrides[bid.validatorAddress]
                : bid.waitTimer.waitDurationMs;

            let waitCertificate;
            try {
                waitCertificate = bid.node.enclave.createWaitCertificate(
                    bid.waitTimer,
                    blockDataHash,
                    elapsedMs,
                    {
                        bypassElapsedCheck: !bid.verified || bid.compromised || elapsedMs < bid.waitTimer.waitDurationMs
                    }
                );
            } catch (err) {
                rejectedBids.push({
                    validatorAddress: bid.validatorAddress,
                    enclaveId: bid.enclaveId,
                    hardwareModel: bid.hardwareModel,
                    waitDurationMs: bid.waitDurationMs,
                    reason: err.message,
                    checks: null
                });
                continue;
            }

            const certCheck = verifyWaitCertificate(
                waitCertificate,
                previousBlockHash,
                this.hardwareAuthority,
                { minWaitMs: this.minWaitMs, maxWaitMs: this.maxWaitMs }
            );

            if (!certCheck.valid) {
                rejectedBids.push({
                    validatorAddress: bid.validatorAddress,
                    enclaveId: bid.enclaveId,
                    hardwareModel: bid.hardwareModel,
                    waitDurationMs: bid.waitDurationMs,
                    reason: certCheck.reason,
                    checks: certCheck.checks
                });
                continue;
            }

            const cTest = this.evaluateCTest(bid.validatorAddress, currentBlockHeight);
            if (!cTest.passed) {
                rejectedBids.push({
                    validatorAddress: bid.validatorAddress,
                    enclaveId: bid.enclaveId,
                    hardwareModel: bid.hardwareModel,
                    waitDurationMs: bid.waitDurationMs,
                    reason: cTest.reason,
                    checks: { ...certCheck.checks, cTestPassed: false }
                });
                continue;
            }

            winnerBid = bid;
            winnerCert = waitCertificate;
            break;
        }

        if (!winnerBid || !winnerCert) {
            throw new Error('No valid verified-hardware winner available for PoET consensus round');
        }

        if (!simulatedClock) {
            const delayMs = Math.max(0, Math.round(winnerBid.waitDurationMs * clockScale));
            await new Promise((resolve) => setTimeout(resolve, delayMs));
        }

        // Update participation & win stats
        this.totalRounds += 1;
        this.lastBlockHeight = currentBlockHeight;

        for (const node of activeVerified) {
            node.stats.roundsParticipated += 1;
        }
        winnerBid.node.stats.wins += 1;
        winnerBid.node.stats.lastWonHeight = currentBlockHeight;

        // Evaluate z-test across all registered nodes and quarantine any newly flagged verified node
        const zScores = {};
        for (const node of this.nodes.values()) {
            const zResult = this.evaluateZTest(node.address);
            if (zResult.flagged && !node.stats.quarantined && node.enclave.verified) {
                this.quarantineNode(
                    node.address,
                    `Z-test anomaly detected: z=${zResult.zScore.toFixed(2)} > ${this.zTestMax} after ${zResult.totalRounds} rounds (${zResult.wins} wins vs ${zResult.expectedWins.toFixed(2)} expected)`
                );
                zResult.quarantined = true;
            }
            zScores[node.address] = zResult;
        }

        return {
            winner: {
                validatorAddress: winnerBid.validatorAddress,
                enclaveId: winnerBid.enclaveId,
                hardwareModel: winnerBid.hardwareModel,
                waitDurationMs: winnerBid.waitDurationMs,
                compromised: winnerBid.compromised
            },
            waitCertificate: winnerCert,
            allBids: bids.map((b) => ({
                validatorAddress: b.validatorAddress,
                enclaveId: b.enclaveId,
                hardwareModel: b.hardwareModel,
                verified: b.verified,
                compromised: b.compromised,
                waitDurationMs: b.waitDurationMs
            })),
            rejectedBids,
            localMeanWaitTimeMs,
            effectiveBlockTimeMs: winnerBid.waitDurationMs,
            zScores
        };
    }

    /**
     * Calculates the block hash binding previousHash, timestamp, transactions,
     * validator address, and WaitCertificate signature & waitDurationMs.
     */
    calculateHash() {
        const cert = (this.block && this.block.waitCertificate) ? this.block.waitCertificate : {};
        return SHA256(
            this.block.previousHash +
            this.block.timestamp +
            JSON.stringify(this.block.transactions) +
            (this.block.validator || '') +
            (cert.signature || '') +
            (cert.waitDurationMs !== undefined ? cert.waitDurationMs : '')
        ).toString();
    }

    /**
     * Attaches the WaitCertificate metadata and finalizes the block hash.
     */
    generateBlock(waitCertificate = null) {
        if (waitCertificate) {
            this.block.waitCertificate = waitCertificate;
            this.block.hardwareModel = waitCertificate.hardwareModel;
            this.block.waitDurationMs = waitCertificate.waitDurationMs;
            if (!this.block.validator) {
                this.block.validator = waitCertificate.validatorAddress;
            }
        }
        this.block.hash = this.calculateHash();
        return this.block;
    }

    getStats() {
        const nodes = [];
        for (const node of this.nodes.values()) {
            const zTest = this.evaluateZTest(node.address);
            nodes.push({
                address: node.address,
                enclaveId: node.enclave.enclaveId,
                hardwareModel: node.enclave.hardwareModel,
                verified: node.enclave.verified,
                compromised: node.enclave.compromised,
                revoked: this.hardwareAuthority.isRevoked(node.enclave.enclaveId),
                ...node.stats,
                zScore: zTest.zScore,
                expectedWins: zTest.expectedWins,
                flagged: zTest.flagged
            });
        }
        return {
            totalRounds: this.totalRounds,
            activeVerifiedCount: this.getActiveVerifiedNodes().length,
            targetBlockTimeMs: this.targetBlockTimeMs,
            localMeanWaitTimeMs: this.getLocalMeanWaitTime(),
            nodes
        };
    }

    resetStats() {
        this.totalRounds = 0;
        this.lastBlockHeight = 0;
        for (const node of this.nodes.values()) {
            node.stats = {
                wins: 0,
                roundsParticipated: 0,
                lastWonHeight: null,
                quarantined: false,
                quarantineReason: null
            };
        }
    }
}

module.exports = ProofOfElapsedTime;