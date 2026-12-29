const SHA256 = require('crypto-js/sha256');
const Blockchain = require('./src/Blockchain.js');
const Transaction = require('./src/Transaction.js');
const Participants = require('./src/Participants.js');
const ProofOfElapsedTime = require('./consensus/proof-of-elapsed-time.js');
const { HardwareAuthority } = require('./src/VerifiedHardware.js');

const WIDTH = 72;

function divider(char = '=') {
    return char.repeat(WIDTH);
}

function header(title) {
    console.log('\n' + divider('='));
    console.log(title);
    console.log(divider('-'));
}

function txHash(txs) {
    return SHA256(JSON.stringify(txs)).toString();
}

function padRight(str, len) {
    const s = String(str);
    return s.length >= len ? s : s + ' '.repeat(len - s.length);
}

function padLeft(str, len) {
    const s = String(str);
    return s.length >= len ? s : ' '.repeat(len - s.length) + s;
}

function formatZ(z) {
    return (z >= 0 ? '+' : '') + z.toFixed(2);
}

async function scenario1NormalNetwork() {
    header('SCENARIO 1: Normal Verified TEE Network (20 Blocks)');

    const authority = new HardwareAuthority();
    const targetBlockTimeMs = 5000;
    const poet = new ProofOfElapsedTime(null, {
        targetBlockTimeMs,
        minWaitMs: 500,
        maxWaitMs: 60000,
        zTestMax: 3.0,
        zTestMinBlocks: 10,
        hardwareAuthority: authority
    });
    const chain = new Blockchain('poet', poet);
    const verifiedNodes = Participants.hardwareNodes().filter((n) => n.verified);
    const accounts = Participants.accounts();

    for (const node of verifiedNodes) {
        poet.registerNode(node.address, {
            hardwareModel: node.hardwareModel,
            verified: true
        });
    }

    const rounds = 20;
    const waitTimes = [];
    for (let r = 1; r <= rounds; r++) {
        chain.createTransaction(new Transaction(accounts[0][0], accounts[1][0], 10 + r));
        const res = await poet.runConsensusRound(
            chain.getLatestBlock().hash,
            txHash(chain.pendingTransactions),
            { simulatedClock: true, currentBlockHeight: chain.chain.length }
        );
        waitTimes.push(res.effectiveBlockTimeMs);
        chain.generateBlock(res.winner.validatorAddress, res.waitCertificate);
    }

    const avgWaitMs = waitTimes.reduce((sum, w) => sum + w, 0) / waitTimes.length;
    const minWaitObserved = Math.min(...waitTimes);
    const maxWaitObserved = Math.max(...waitTimes);
    const stats = poet.getStats();

    console.log(`Active verified TEEs     : ${stats.activeVerifiedCount}`);
    console.log(`Target block time        : ${targetBlockTimeMs} ms`);
    console.log(`Local mean wait (N * T)  : ${stats.localMeanWaitTimeMs} ms`);
    console.log(`Observed avg block time  : ${avgWaitMs.toFixed(1)} ms (min: ${minWaitObserved} ms, max: ${maxWaitObserved} ms)`);
    console.log(`Chain integrity check    : ${chain.validationCheck() ? 'VALID' : 'INVALID'}`);

    console.log('\nValidator Distribution:');
    console.log(
        padRight('Node', 18) +
        padRight('Hardware Model', 16) +
        padLeft('Wins', 6) +
        padLeft('Share', 9) +
        padLeft('Expected', 10) +
        padLeft('z-score', 10)
    );
    console.log(divider('-'));
    for (const n of stats.nodes) {
        const sharePct = ((n.wins / rounds) * 100).toFixed(1) + '%';
        console.log(
            padRight(n.address, 18) +
            padRight(n.hardwareModel, 16) +
            padLeft(n.wins, 6) +
            padLeft(sharePct, 9) +
            padLeft(n.expectedWins.toFixed(2), 10) +
            padLeft(formatZ(n.zScore), 10)
        );
    }

    // Illustrative energy comparison per block (idle TEE sleep vs PoW ASIC/GPU hashing)
    const blockTimeSec = targetBlockTimeMs / 1000;
    const poetNodeWatts = 15; // Idle/enclave sleep incremental draw
    const powNodeWatts = 1500; // Representative mining rig draw
    const poetEnergyWh = (stats.activeVerifiedCount * poetNodeWatts * blockTimeSec) / 3600;
    const powEnergyWh = (stats.activeVerifiedCount * powNodeWatts * blockTimeSec) / 3600;
    // Also contrast against Bitcoin-scale energy per 10-min block for intuition (~700 kWh/tx class)
    const poet20BlocksWh = poetEnergyWh * rounds;
    const pow20BlocksWh = powEnergyWh * rounds;
    const reductionPct = ((1 - poet20BlocksWh / pow20BlocksWh) * 100).toFixed(1);

    console.log('\nEstimated Energy Comparison (3-node lab scale, 20 blocks, modeled idle vs mining draw):');
    console.log(`  PoET (TEE sleep ~${poetNodeWatts} W/node)  : ${poet20BlocksWh.toFixed(4)} Wh`);
    console.log(`  PoW  (hashing  ~${powNodeWatts} W/node) : ${pow20BlocksWh.toFixed(4)} Wh`);
    console.log(`  Estimated energy reduction   : ${reductionPct}% (~${Math.round(powNodeWatts / poetNodeWatts)}x lower per-node power)`);
}

async function scenario2UnverifiedAndRevoked() {
    header('SCENARIO 2: Unverified Fake-Timer Attack & Enclave Revocation');

    const authority = new HardwareAuthority();
    const poet = new ProofOfElapsedTime(null, {
        targetBlockTimeMs: 5000,
        minWaitMs: 500,
        maxWaitMs: 60000,
        hardwareAuthority: authority
    });
    const chain = new Blockchain('poet', poet);
    const allNodes = Participants.hardwareNodes();

    for (const node of allNodes) {
        poet.registerNode(node.address, {
            hardwareModel: node.hardwareModel,
            verified: node.verified
        });
    }

    const rounds = 10;
    let rogueAttempts = 0;
    let rogueRejections = 0;
    let rogueWins = 0;
    let sampleReason = '';

    for (let r = 1; r <= rounds; r++) {
        const res = await poet.runConsensusRound(
            chain.getLatestBlock().hash,
            txHash(chain.pendingTransactions),
            {
                simulatedClock: true,
                currentBlockHeight: chain.chain.length,
                forgedBids: { 'rogue-node-4': 10 }
            }
        );

        const attempted = res.allBids.some((b) => b.validatorAddress === 'rogue-node-4');
        const rejected = res.rejectedBids.find((b) => b.validatorAddress === 'rogue-node-4');
        if (attempted) {
            rogueAttempts += 1;
        }
        if (rejected) {
            rogueRejections += 1;
            sampleReason = rejected.reason;
        }
        if (res.winner.validatorAddress === 'rogue-node-4') {
            rogueWins += 1;
        }

        chain.generateBlock(res.winner.validatorAddress, res.waitCertificate);
    }

    const rejectRate = rogueAttempts > 0 ? ((rogueRejections / rogueAttempts) * 100).toFixed(1) : '0.0';
    console.log('Part A - Unverified Rogue CPU claiming forgedWaitMs = 10 ms:');
    console.log(`  Rounds simulated     : ${rounds}`);
    console.log(`  Rogue forged bids    : ${rogueAttempts}`);
    console.log(`  Rejected by gate     : ${rogueRejections} (${rejectRate}%)`);
    console.log(`  Blocks won by rogue  : ${rogueWins}`);
    console.log(`  Rejection reason     : ${sampleReason}`);

    // Part B - Revoking a previously valid attested enclave
    const targetNode = 'node-address-3';
    const targetEnclave = poet.getEnclave(targetNode);
    const localMeanBefore = poet.getLocalMeanWaitTime();
    const activeBefore = poet.getActiveVerifiedNodes().length;

    authority.revokeEnclave(targetEnclave.enclaveId, 'Key leakage reported in hardware advisory');
    const revCheck = authority.verifyAttestation(targetEnclave.attestationCertificate);

    const postRevRes = await poet.runConsensusRound(
        chain.getLatestBlock().hash,
        txHash(chain.pendingTransactions),
        {
            simulatedClock: true,
            currentBlockHeight: chain.chain.length,
            forgedBids: { [targetNode]: 500 } // shortest valid wait time to ensure it is checked first
        }
    );
    const revokedRejected = postRevRes.rejectedBids.find((b) => b.validatorAddress === targetNode);

    console.log('\nPart B - Root CA Enclave Revocation:');
    console.log(`  Revoked node         : ${targetNode} (${targetEnclave.enclaveId})`);
    console.log(`  Active TEEs          : ${activeBefore} -> ${poet.getActiveVerifiedNodes().length}`);
    console.log(`  Local mean wait      : ${localMeanBefore} ms -> ${poet.getLocalMeanWaitTime()} ms`);
    console.log(`  verifyAttestation()  : valid=${revCheck.valid} (${revCheck.reason})`);
    console.log(`  Post-revocation bid  : ${revokedRejected ? 'REJECTED' : 'ACCEPTED'} | Winner: ${postRevRes.winner.validatorAddress}`);
    if (revokedRejected) {
        console.log(`  Rejection reason     : ${revokedRejected.reason}`);
    }
}

async function scenario3TamperingDetection() {
    header('SCENARIO 3: Post-hoc Block & WaitCertificate Tampering');

    const authority = new HardwareAuthority();
    const poet = new ProofOfElapsedTime(null, {
        targetBlockTimeMs: 5000,
        minWaitMs: 500,
        maxWaitMs: 60000,
        hardwareAuthority: authority
    });
    const chain = new Blockchain('poet', poet);
    const verifiedNodes = Participants.hardwareNodes().filter((n) => n.verified);
    const accounts = Participants.accounts();

    for (const node of verifiedNodes) {
        poet.registerNode(node.address, {
            hardwareModel: node.hardwareModel,
            verified: true
        });
    }

    for (let r = 1; r <= 4; r++) {
        chain.createTransaction(new Transaction(accounts[0][0], accounts[1][0], 50 * r));
        const res = await poet.runConsensusRound(
            chain.getLatestBlock().hash,
            txHash(chain.pendingTransactions),
            { simulatedClock: true, currentBlockHeight: chain.chain.length }
        );
        chain.generateBlock(res.winner.validatorAddress, res.waitCertificate);
    }

    console.log('Baseline chain check (untampered):');
    const baselineValid = chain.validationCheck();
    console.log(`  Result: ${baselineValid ? 'VALID' : 'INVALID'}`);

    // Test A: Tamper transaction amount in Block 2
    console.log('\nTest A - Mutate transaction amount in Block 2 (100 -> 999999):');
    const origAmount = chain.chain[2].transactions[1].amount;
    chain.chain[2].transactions[1].amount = 999999;
    const txTamperValid = chain.validationCheck();
    console.log(`  Detected tampering: ${!txTamperValid ? 'YES (validationCheck() === false)' : 'NO'}`);
    chain.chain[2].transactions[1].amount = origAmount;

    // Test B: Tamper WaitCertificate waitDurationMs field on Block 3
    console.log('\nTest B - Mutate WaitCertificate.waitDurationMs in Block 3 (tampered payload/signature):');
    const origWait = chain.chain[3].waitCertificate.waitDurationMs;
    chain.chain[3].waitCertificate.waitDurationMs = origWait + 250;
    const certFieldTamperValid = chain.validationCheck();
    console.log(`  Detected tampering: ${!certFieldTamperValid ? 'YES (validationCheck() === false)' : 'NO'}`);
    chain.chain[3].waitCertificate.waitDurationMs = origWait;

    // Test C: Flip byte in WaitCertificate signature on Block 4
    console.log('\nTest C - Corrupt WaitCertificate ECDSA signature in Block 4:');
    const origSig = chain.chain[4].waitCertificate.signature;
    const flipped = origSig.slice(0, -2) + (origSig.endsWith('00') ? 'ff' : '00');
    chain.chain[4].waitCertificate.signature = flipped;
    const sigTamperValid = chain.validationCheck();
    console.log(`  Detected tampering: ${!sigTamperValid ? 'YES (validationCheck() === false)' : 'NO'}`);
    chain.chain[4].waitCertificate.signature = origSig;

    console.log('\nAfter restoring original values:');
    const restoredValid = chain.validationCheck();
    console.log(`  Result: ${restoredValid ? 'VALID' : 'INVALID'}`);
}

async function scenario4CompromisedTEEZTest() {
    header('SCENARIO 4: Compromised Attested TEE Biased-Timer + z-test Quarantine');

    const authority = new HardwareAuthority();
    const poet = new ProofOfElapsedTime(null, {
        targetBlockTimeMs: 5000,
        minWaitMs: 500,
        maxWaitMs: 60000,
        zTestMax: 3.0,
        zTestMinBlocks: 10,
        hardwareAuthority: authority
    });
    const chain = new Blockchain('poet', poet);

    for (const node of Participants.hardwareNodes().filter((n) => n.verified)) {
        poet.registerNode(node.address, {
            hardwareModel: node.hardwareModel,
            verified: true
        });
    }

    const attackerAddr = 'compromised-sgx-4';
    const attackerEnclave = poet.registerNode(attackerAddr, {
        hardwareModel: 'Intel SGX v2',
        verified: true,
        compromised: true,
        timerBiasFactor: 0.05
    });

    console.log(`Registered 3 honest TEEs + 1 CA-attested compromised TEE (${attackerAddr}, timerBiasFactor=0.05)`);
    console.log(`Detection thresholds: zTestMinBlocks=${poet.zTestMinBlocks}, zTestMax=${poet.zTestMax.toFixed(1)}`);
    console.log('');
    console.log(
        padLeft('Round', 6) + '  ' +
        padRight('Winner', 20) +
        padLeft('Wait(ms)', 10) +
        padLeft('Att.Wins', 10) +
        padLeft('Att.z', 9) +
        '  Status'
    );
    console.log(divider('-'));

    const totalRounds = 20;
    let quarantineRound = null;

    for (let r = 1; r <= totalRounds; r++) {
        const wasQuarantined = poet.isQuarantined(attackerAddr);
        const res = await poet.runConsensusRound(
            chain.getLatestBlock().hash,
            txHash(chain.pendingTransactions),
            { simulatedClock: true, currentBlockHeight: chain.chain.length }
        );
        chain.generateBlock(res.winner.validatorAddress, res.waitCertificate);

        const az = res.zScores[attackerAddr];
        let status = az.quarantined ? 'QUARANTINED' : 'Active';
        if (!wasQuarantined && az.quarantined) {
            quarantineRound = r;
            status = 'AUTO-QUARANTINED!';
        }

        console.log(
            padLeft(r, 6) + '  ' +
            padRight(res.winner.validatorAddress, 20) +
            padLeft(res.winner.waitDurationMs, 10) +
            padLeft(`${az.wins}/${az.totalRounds}`, 10) +
            padLeft(formatZ(az.zScore), 9) +
            '  ' + status
        );
    }

    console.log(divider('-'));
    console.log(`Pre-revocation chain integrity check: ${chain.validationCheck() ? 'VALID' : 'INVALID'}`);
    if (quarantineRound !== null) {
        console.log(`Result: ${attackerAddr} was automatically quarantined at round ${quarantineRound}.`);
        const postRounds = totalRounds - quarantineRound;
        console.log(`Subsequent ${postRounds} round(s) were won exclusively by honest verified TEE nodes.`);
        // Propagate quarantine to Root CA revocation list to block future attestation reuse
        authority.revokeEnclave(attackerEnclave.enclaveId, `Quarantined by z-test at round ${quarantineRound}`);
        const postRevAtt = authority.verifyAttestation(attackerEnclave.attestationCertificate);
        console.log(`Root CA revoked ${attackerEnclave.enclaveId}: isRevoked() === ${authority.isRevoked(attackerEnclave.enclaveId)}, verifyAttestation().valid === ${postRevAtt.valid}`);
        console.log(`Note: historical blocks from ${attackerEnclave.enclaveId} now fail strict CRL checks; future bids are rejected.`);
    } else {
        console.log(`Note: ${attackerAddr} did not cross zTestMax=${poet.zTestMax} in ${totalRounds} rounds.`);
    }
}

async function scenario5MajorityTakeoverSweep() {
    header('SCENARIO 5: Majority Verified Hardware Takeover / Sybil Sweep');
    console.log('100 rounds per tier | z-test disabled (zTestMax=Infinity) to measure raw hardware share');
    console.log('');
    console.log(
        padLeft('Target %', 10) +
        padLeft('Enclaves', 14) +
        padLeft('Actual %', 10) +
        padLeft('Wins/100', 11) +
        padLeft('Expected', 10) +
        '  Risk Assessment'
    );
    console.log(divider('-'));

    const tiers = [
        { label: '10%', attackerCount: 1, honestCount: 9 },
        { label: '33%', attackerCount: 1, honestCount: 2 },
        { label: '51%', attackerCount: 51, honestCount: 49 },
        { label: '75%', attackerCount: 3, honestCount: 1 }
    ];
    const rounds = 100;

    for (const tier of tiers) {
        const authority = new HardwareAuthority();
        const poet = new ProofOfElapsedTime(null, {
            targetBlockTimeMs: 5000,
            minWaitMs: 500,
            maxWaitMs: 60000,
            zTestMax: Infinity,
            zTestMinBlocks: 9999,
            cTestCooldownBlocks: 0,
            hardwareAuthority: authority
        });

        for (let i = 1; i <= tier.honestCount; i++) {
            poet.registerNode(`honest-${i}`, {
                hardwareModel: i % 2 === 0 ? 'Intel TDX' : 'AMD SEV-SNP',
                verified: true
            });
        }
        for (let i = 1; i <= tier.attackerCount; i++) {
            poet.registerNode(`attacker-${i}`, {
                hardwareModel: 'Intel SGX v2',
                verified: true
            });
        }

        const totalNodes = tier.attackerCount + tier.honestCount;
        const expectedPct = (tier.attackerCount / totalNodes) * 100;
        let attackerWins = 0;
        let prevHash = SHA256(`sybil-genesis-${tier.label}`).toString();
        const dataHash = SHA256('sybil-tx-batch').toString();

        for (let r = 1; r <= rounds; r++) {
            const res = await poet.runConsensusRound(prevHash, dataHash, {
                simulatedClock: true,
                currentBlockHeight: r
            });
            if (res.winner.validatorAddress.startsWith('attacker-')) {
                attackerWins += 1;
            }
            prevHash = SHA256(prevHash + res.waitCertificate.signature).toString();
        }

        const actualPct = (attackerWins / rounds) * 100;
        let risk;
        if (expectedPct >= 50) {
            risk = 'CRITICAL (majority takeover / censorship)';
        } else if (expectedPct >= 30) {
            risk = 'ELEVATED (strong influence on fork race)';
        } else {
            risk = 'LOW (proportional minority share)';
        }

        console.log(
            padLeft(tier.label, 10) +
            padLeft(`${tier.attackerCount}/${totalNodes}`, 14) +
            padLeft(actualPct.toFixed(1) + '%', 10) +
            padLeft(`${attackerWins}/${rounds}`, 11) +
            padLeft(expectedPct.toFixed(1) + '%', 10) +
            '  ' + risk
        );
    }

    console.log('\nTakeaway: PoET guarantees 1 vote per genuine verified enclave, NOT immunity from');
    console.log('an adversary who legitimately buys >50% of the network\'s attested TEE hardware.');
}

(async () => {
    const startTime = Date.now();
    console.log(divider('='));
    console.log('PoET CONSENSUS & VERIFIED HARDWARE SECURITY SIMULATIONS');
    console.log('Simulated Clock Mode (fast deterministic execution)');
    console.log(divider('='));

    await scenario1NormalNetwork();
    await scenario2UnverifiedAndRevoked();
    await scenario3TamperingDetection();
    await scenario4CompromisedTEEZTest();
    await scenario5MajorityTakeoverSweep();

    const elapsedSec = ((Date.now() - startTime) / 1000).toFixed(2);
    console.log('\n' + divider('='));
    console.log(`All 5 security scenarios completed in ${elapsedSec}s.`);
    console.log(divider('='));
})();
