const SHA256 = require('crypto-js/sha256');
const Blockchain = require('./src/Blockchain.js');
const Transaction = require('./src/Transaction.js');
const Participants = require('./src/Participants.js');
const ProofOfElapsedTime = require('./consensus/proof-of-elapsed-time.js');
const { HardwareAuthority, verifyWaitCertificate } = require('./src/VerifiedHardware.js');

const repeat_lines = 60;
const ROUND_COUNT = 4;
const CLOCK_SCALE = 0.1; // Fast real-timer demo (~1-3s total)

function hashTransactions(transactions) {
    return SHA256(JSON.stringify(transactions)).toString();
}

function shortHash(value, length = 16) {
    return typeof value === 'string' && value.length > length
        ? `${value.slice(0, length)}...`
        : String(value);
}

(async () => {
    console.log('-'.repeat(repeat_lines));
    console.log('New Blockchain started with Proof of Elapsed Time (PoET)');
    console.log('Mode: Real timers scaled by 0.1x | Verified Hardware (TEE)');
    console.log('-'.repeat(repeat_lines));

    const hardwareAuthority = new HardwareAuthority('Intel Attestation Service (Simulated Root CA)');
    const poet = new ProofOfElapsedTime(null, {
        targetBlockTimeMs: 3000,
        minWaitMs: 300,
        maxWaitMs: 12000,
        zTestMax: 3.0,
        zTestMinBlocks: 10,
        cTestCooldownBlocks: 0,
        hardwareAuthority
    });

    const blockchain = new Blockchain('poet', poet);
    console.log('Genesis Block 0 created | Hash: ' + shortHash(blockchain.getLatestBlock().hash));
    console.log('-'.repeat(repeat_lines));

    console.log('\nNodes joining the network & hardware attestation...');
    const hardwareNodes = Participants.hardwareNodes();
    for (const node of hardwareNodes) {
        const enclave = poet.registerNode(node.address, {
            hardwareModel: node.hardwareModel,
            verified: node.verified
        });
        const att = hardwareAuthority.verifyAttestation(enclave.attestationCertificate);
        const status = att.valid ? 'ATTESTED' : `UNVERIFIED (${att.reason})`;
        console.log(`  - ${node.address} | ${node.hardwareModel} | ${enclave.enclaveId} | ${status}`);
    }

    console.log(`\nActive verified TEEs: ${poet.getActiveVerifiedNodes().length}`);
    console.log(`Target block time (T_target): ${poet.targetBlockTimeMs} ms`);
    console.log(`Local mean wait (N * T_target): ${poet.getLocalMeanWaitTime()} ms`);

    const accounts = Participants.accounts();
    const roundTransactions = [
        [
            new Transaction(accounts[0][0], accounts[1][0], 100),
            new Transaction(accounts[1][0], accounts[0][0], 50)
        ],
        [
            new Transaction(accounts[1][0], accounts[0][0], 130)
        ],
        [
            new Transaction(accounts[0][0], accounts[1][0], 45),
            new Transaction(accounts[1][0], accounts[0][0], 20)
        ],
        [
            new Transaction(accounts[0][0], accounts[1][0], 75)
        ]
    ];

    for (let round = 1; round <= ROUND_COUNT; round++) {
        console.log('\n' + '-'.repeat(repeat_lines));
        console.log(`PoET Round ${round} -> Creating Block ${round}...`);
        if (round > 1) {
            console.log('Previous round winner reward transaction included in pending pool.');
        }

        for (const tx of roundTransactions[round - 1]) {
            blockchain.createTransaction(tx);
        }

        const prevHash = blockchain.getLatestBlock().hash;
        const blockDataHash = hashTransactions(blockchain.pendingTransactions);
        const timerStart = Date.now();

        const result = await poet.runConsensusRound(prevHash, blockDataHash, {
            simulatedClock: false,
            clockScale: CLOCK_SCALE,
            currentBlockHeight: blockchain.chain.length,
            unverifiedForgedWaitMs: 15
        });

        const wallElapsedMs = Date.now() - timerStart;
        console.log(`Local mean wait (N * T_target): ${result.localMeanWaitTimeMs} ms`);
        console.log('Submitted timer bids:');
        for (const bid of result.allBids) {
            const tag = bid.verified ? 'VERIFIED TEE' : 'UNVERIFIED';
            console.log(`  * ${bid.validatorAddress} [${bid.hardwareModel}, ${tag}]: ${bid.waitDurationMs} ms`);
        }

        if (result.rejectedBids.length > 0) {
            console.log('Rejected bids:');
            for (const rej of result.rejectedBids) {
                console.log(`  ! REJECTED ${rej.validatorAddress} (${rej.waitDurationMs} ms): ${rej.reason}`);
            }
        }

        const certCheck = verifyWaitCertificate(
            result.waitCertificate,
            prevHash,
            hardwareAuthority,
            { minWaitMs: poet.minWaitMs, maxWaitMs: poet.maxWaitMs }
        );

        const block = blockchain.generateBlock(result.winner.validatorAddress, result.waitCertificate);

        console.log(`Winner: ${result.winner.validatorAddress} (${result.winner.hardwareModel}, wait ${result.winner.waitDurationMs} ms, scaled timer ${wallElapsedMs} ms)`);
        console.log(`Attestation verification: ${certCheck.valid ? 'VALID' : 'INVALID'} (${JSON.stringify(certCheck.checks)})`);
        console.log(`Block ${block.block} created | Hash: ${block.hash}`);
    }

    // Security demonstration: unverified node trying to forge a block directly
    console.log('\n' + '-'.repeat(repeat_lines));
    console.log('Security test: Forged block rejection attempt...');
    const forgedCertificate = {
        enclaveId: 'FAKE-TEE-0001',
        validatorAddress: 'rogue-node-4',
        hardwareModel: 'Unverified Commodity CPU',
        mrenclave: '0'.repeat(64),
        previousBlockHash: blockchain.getLatestBlock().hash,
        blockDataHash: hashTransactions(blockchain.pendingTransactions),
        waitDurationMs: 1,
        elapsedMs: 1,
        localMeanWaitTimeMs: poet.getLocalMeanWaitTime(),
        issuedAt: Date.now(),
        attestationCertificate: null,
        signature: 'deadbeef'
    };

    try {
        blockchain.generateBlock('rogue-node-4', forgedCertificate);
        console.log('ERROR: Forged block was unexpectedly accepted!');
        process.exitCode = 1;
    } catch (err) {
        console.log(`Caught expected rejection: ${err.message}`);
        console.log(`Chain length unchanged: ${blockchain.chain.length} blocks`);
    }

    // Validation check of the blockchain
    console.log('\n' + '-'.repeat(repeat_lines) + '\n' + '-'.repeat(repeat_lines));
    console.log('Validation check...');
    const isValid = blockchain.validationCheck();
    if (!isValid) {
        process.exitCode = 1;
    }

    // Print balances
    console.log('\n' + '-'.repeat(repeat_lines));
    console.log('Balances:');
    for (const node of hardwareNodes) {
        console.log(`Balance of ${node.address}:\t${blockchain.getBalanceOfAddress(node.address)}`);
    }
    for (const account of accounts) {
        console.log(`Balance of ${account[0]}:\t${blockchain.getBalanceOfAddress(account[0])}`);
    }

    // Print summarized blockchain JSON (abbreviating lengthy PEM keys / signatures for readable CLI output)
    const summaryChain = blockchain.chain.map((b) => {
        if (!b.waitCertificate) {
            return b;
        }
        return {
            block: b.block,
            previousHash: shortHash(b.previousHash, 20),
            timestamp: b.timestamp,
            validator: b.validator,
            hardwareModel: b.hardwareModel,
            waitDurationMs: b.waitDurationMs,
            transactions: b.transactions,
            waitCertificate: {
                enclaveId: b.waitCertificate.enclaveId,
                validatorAddress: b.waitCertificate.validatorAddress,
                mrenclave: shortHash(b.waitCertificate.mrenclave, 16),
                previousBlockHash: shortHash(b.waitCertificate.previousBlockHash, 16),
                waitDurationMs: b.waitCertificate.waitDurationMs,
                elapsedMs: b.waitCertificate.elapsedMs,
                signature: shortHash(b.waitCertificate.signature, 20),
                attestationIssuer: b.waitCertificate.attestationCertificate.issuer
            },
            hash: b.hash
        };
    });

    console.log('\n' + '-'.repeat(repeat_lines) + '\n' + '-'.repeat(repeat_lines));
    console.log('Blockchain Summary');
    console.log(JSON.stringify(summaryChain, null, 2));
    console.log('-'.repeat(repeat_lines));
    console.log('Pending transactions');
    console.log(JSON.stringify(blockchain.pendingTransactions, null, 2));
})();