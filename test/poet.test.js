const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');
const crypto = require('node:crypto');

const Blockchain = require('../src/Blockchain.js');
const Transaction = require('../src/Transaction.js');
const Participants = require('../src/Participants.js');
const ProofOfElapsedTime = require('../consensus/proof-of-elapsed-time.js');
const {
    APPROVED_MRENCLAVE,
    HardwareAuthority,
    TEEEnclave,
    verifyWaitCertificate
} = require('../src/VerifiedHardware.js');

const REPO_ROOT = path.resolve(__dirname, '..');

function makeEnclaveKeyPem() {
    return crypto.generateKeyPairSync('ec', {
        namedCurve: 'prime256v1',
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    }).publicKey;
}

describe('HardwareAuthority', () => {
    it('issues and verifies a valid attestation certificate', () => {
        const ca = new HardwareAuthority('Test Root CA');
        const cert = ca.issueAttestation({
            enclaveId: 'TEE-TEST-01',
            nodeAddress: 'node-1',
            hardwareModel: 'Intel SGX v2',
            mrenclave: APPROVED_MRENCLAVE,
            enclavePublicKey: makeEnclaveKeyPem()
        });

        assert.equal(cert.issuer, 'Test Root CA');
        assert.ok(cert.authoritySignature);

        const res = ca.verifyAttestation(cert);
        assert.equal(res.valid, true);
        assert.equal(res.checks.certificatePresent, true);
        assert.equal(res.checks.signatureValid, true);
        assert.equal(res.checks.mrenclaveMatch, true);
        assert.equal(res.checks.notRevoked, true);
    });

    it('rejects tampered attestation signature', () => {
        const ca = new HardwareAuthority();
        const cert = ca.issueAttestation({
            enclaveId: 'TEE-TEST-02',
            nodeAddress: 'node-2',
            hardwareModel: 'Intel TDX',
            mrenclave: APPROVED_MRENCLAVE,
            enclavePublicKey: makeEnclaveKeyPem()
        });

        const tampered = { ...cert, hardwareModel: 'AMD SEV-SNP' };
        const res = ca.verifyAttestation(tampered);
        assert.equal(res.valid, false);
        assert.equal(res.checks.signatureValid, false);
    });

    it('rejects unapproved MRENCLAVE measurement', () => {
        const ca = new HardwareAuthority();
        const badMr = 'a'.repeat(64);
        const cert = ca.issueAttestation({
            enclaveId: 'TEE-TEST-03',
            nodeAddress: 'node-3',
            hardwareModel: 'Intel SGX v2',
            mrenclave: badMr,
            enclavePublicKey: makeEnclaveKeyPem()
        });

        const res = ca.verifyAttestation(cert);
        assert.equal(res.valid, false);
        assert.equal(res.checks.signatureValid, true);
        assert.equal(res.checks.mrenclaveMatch, false);
        assert.match(res.reason, /MRENCLAVE/i);
    });

    it('rejects certificate issued by a different CA', () => {
        const caA = new HardwareAuthority('CA-A');
        const caB = new HardwareAuthority('CA-B');
        const certFromA = caA.issueAttestation({
            enclaveId: 'TEE-TEST-04',
            nodeAddress: 'node-4',
            hardwareModel: 'AMD SEV-SNP',
            mrenclave: APPROVED_MRENCLAVE,
            enclavePublicKey: makeEnclaveKeyPem()
        });

        const res = caB.verifyAttestation(certFromA);
        assert.equal(res.valid, false);
        assert.equal(res.checks.signatureValid, false);
    });

    it('rejects revoked enclaves', () => {
        const ca = new HardwareAuthority();
        const cert = ca.issueAttestation({
            enclaveId: 'TEE-REV-01',
            nodeAddress: 'node-rev',
            hardwareModel: 'Intel SGX v2',
            mrenclave: APPROVED_MRENCLAVE,
            enclavePublicKey: makeEnclaveKeyPem()
        });

        assert.equal(ca.isRevoked('TEE-REV-01'), false);
        assert.equal(ca.verifyAttestation(cert).valid, true);

        ca.revokeEnclave('TEE-REV-01', 'Security advisory');
        assert.equal(ca.isRevoked('TEE-REV-01'), true);

        const res = ca.verifyAttestation(cert);
        assert.equal(res.valid, false);
        assert.equal(res.checks.notRevoked, false);
        assert.match(res.reason, /revoked/i);
    });
});

describe('TEEEnclave & verifyWaitCertificate', () => {
    it('verifies a valid WaitCertificate issued by an attested enclave', () => {
        const ca = new HardwareAuthority();
        const enclave = new TEEEnclave({
            nodeAddress: 'node-address-1',
            hardwareModel: 'Intel SGX v2',
            verified: true,
            hardwareAuthority: ca
        });
        const prevHash = 'prev-hash-0001';
        const dataHash = 'data-hash-0001';
        const timer = enclave.createWaitTimer(prevHash, 5000, { minWaitMs: 500, maxWaitMs: 60000 });
        const cert = enclave.createWaitCertificate(timer, dataHash, timer.waitDurationMs);

        const res = verifyWaitCertificate(cert, prevHash, ca, { minWaitMs: 500, maxWaitMs: 60000 });
        assert.equal(res.valid, true);
        assert.equal(res.checks.hardwareAttestation, true);
        assert.equal(res.checks.mrenclaveMatch, true);
        assert.equal(res.checks.signatureValid, true);
        assert.equal(res.checks.prevHashBound, true);
        assert.equal(res.checks.elapsedTimeValid, true);
    });

    it('rejects previousBlockHash replay mismatch', () => {
        const ca = new HardwareAuthority();
        const enclave = new TEEEnclave({ nodeAddress: 'n1', verified: true, hardwareAuthority: ca });
        const timer = enclave.createWaitTimer('old-prev-hash', 5000);
        const cert = enclave.createWaitCertificate(timer, 'data-hash', timer.waitDurationMs);

        const res = verifyWaitCertificate(cert, 'new-prev-hash', ca, { minWaitMs: 500 });
        assert.equal(res.valid, false);
        assert.equal(res.checks.prevHashBound, false);
    });

    it('rejects elapsedMs < waitDurationMs in both enclave and verifier', () => {
        const ca = new HardwareAuthority();
        const enclave = new TEEEnclave({ nodeAddress: 'n1', verified: true, hardwareAuthority: ca });
        const timer = enclave.createWaitTimer('prev', 5000, { minWaitMs: 500 });

        assert.throws(
            () => enclave.createWaitCertificate(timer, 'data', timer.waitDurationMs - 10),
            /elapsed/i
        );

        const bypassed = enclave.createWaitCertificate(
            timer,
            'data',
            timer.waitDurationMs - 10,
            { bypassElapsedCheck: true }
        );
        const res = verifyWaitCertificate(bypassed, 'prev', ca, { minWaitMs: 500 });
        assert.equal(res.valid, false);
        assert.equal(res.checks.elapsedTimeValid, false);
    });

    it('rejects waitDurationMs below minWaitMs', () => {
        const ca = new HardwareAuthority();
        const enclave = new TEEEnclave({ nodeAddress: 'n1', verified: true, hardwareAuthority: ca });
        const timer = enclave.createWaitTimer('prev', 5000, { forgedWaitMs: 50 });
        const cert = enclave.createWaitCertificate(timer, 'data', 50, { bypassElapsedCheck: true });

        const res = verifyWaitCertificate(cert, 'prev', ca, { minWaitMs: 500 });
        assert.equal(res.valid, false);
        assert.equal(res.checks.elapsedTimeValid, false);
        assert.match(res.reason, /below minimum/i);
    });

    it('rejects tampered WaitCertificate signature', () => {
        const ca = new HardwareAuthority();
        const enclave = new TEEEnclave({ nodeAddress: 'n1', verified: true, hardwareAuthority: ca });
        const timer = enclave.createWaitTimer('prev', 5000);
        const cert = enclave.createWaitCertificate(timer, 'data', timer.waitDurationMs);
        const tampered = { ...cert, blockDataHash: 'tampered-data-hash' };

        const res = verifyWaitCertificate(tampered, 'prev', ca, { minWaitMs: 500 });
        assert.equal(res.valid, false);
        assert.equal(res.checks.signatureValid, false);
    });

    it('rejects unverified self-signed enclave certificate', () => {
        const ca = new HardwareAuthority();
        const rogue = new TEEEnclave({
            nodeAddress: 'rogue',
            hardwareModel: 'Unverified Commodity CPU',
            verified: false,
            hardwareAuthority: ca
        });
        const timer = rogue.createWaitTimer('prev', 5000, { minWaitMs: 500 });
        const cert = rogue.createWaitCertificate(timer, 'data', timer.waitDurationMs);

        const res = verifyWaitCertificate(cert, 'prev', ca, { minWaitMs: 500 });
        assert.equal(res.valid, false);
        assert.equal(res.checks.hardwareAttestation, false);
    });
});

describe('ProofOfElapsedTime consensus engine', () => {
    it('computes Sawtooth local mean wait time as targetBlockTimeMs * activeVerifiedCount', () => {
        const ca = new HardwareAuthority();
        const poet = new ProofOfElapsedTime(null, {
            targetBlockTimeMs: 4000,
            hardwareAuthority: ca
        });

        assert.equal(poet.getLocalMeanWaitTime(), 0);

        const e1 = poet.registerNode('v1', { verified: true });
        poet.registerNode('v2', { verified: true });
        poet.registerNode('v3', { verified: true });
        poet.registerNode('rogue', { verified: false });

        assert.equal(poet.getLocalMeanWaitTime(), 12000);

        poet.quarantineNode('v2', 'test');
        assert.equal(poet.getLocalMeanWaitTime(), 8000);

        ca.revokeEnclave(e1.enclaveId, 'revoked');
        assert.equal(poet.getLocalMeanWaitTime(), 4000);
    });

    it('samples exponential wait times with expected mean and respects bounds', () => {
        const ca = new HardwareAuthority();
        const enclave = new TEEEnclave({ nodeAddress: 'sample-node', verified: true, hardwareAuthority: ca });
        const localMean = 10000;
        const minWaitMs = 500;
        const maxWaitMs = 60000;
        const samples = [];

        for (let i = 0; i < 400; i++) {
            const timer = enclave.createWaitTimer('prev-' + i, localMean, { minWaitMs, maxWaitMs });
            assert.ok(timer.waitDurationMs >= minWaitMs);
            assert.ok(timer.waitDurationMs <= maxWaitMs);
            samples.push(timer.waitDurationMs);
        }

        const mean = samples.reduce((a, b) => a + b, 0) / samples.length;
        // Generous tolerance for stochastic sample of 400 exponential draws
        assert.ok(mean > 7500 && mean < 12500, `Unexpected sample mean: ${mean}`);
    });

    it('z-test flags and auto-quarantines a biased compromised TEE', async () => {
        const poet = new ProofOfElapsedTime(null, {
            targetBlockTimeMs: 5000,
            minWaitMs: 500,
            maxWaitMs: 60000,
            zTestMax: 3.0,
            zTestMinBlocks: 10
        });

        poet.registerNode('honest-1', { verified: true });
        poet.registerNode('honest-2', { verified: true });
        poet.registerNode('honest-3', { verified: true });
        poet.registerNode('attacker', { verified: true, compromised: true, timerBiasFactor: 0.05 });

        let quarantinedAtRound = null;
        for (let r = 1; r <= 25; r++) {
            const res = await poet.runConsensusRound(`prev-${r}`, `data-${r}`, {
                simulatedClock: true,
                currentBlockHeight: r
            });
            if (quarantinedAtRound === null && res.zScores.attacker.quarantined) {
                quarantinedAtRound = r;
            }
        }

        assert.ok(quarantinedAtRound !== null, 'Compromised TEE should be quarantined by z-test');
        assert.ok(quarantinedAtRound >= 10, 'Should not quarantine before zTestMinBlocks');
        assert.equal(poet.isQuarantined('attacker'), true);
    });

    it('c-test enforces cooldown window when cTestCooldownBlocks > 0', async () => {
        const poet = new ProofOfElapsedTime(null, {
            targetBlockTimeMs: 5000,
            minWaitMs: 500,
            maxWaitMs: 60000,
            cTestCooldownBlocks: 1,
            zTestMax: Infinity
        });

        poet.registerNode('v1', { verified: true });
        poet.registerNode('v2', { verified: true });

        let prevWinner = null;
        for (let r = 1; r <= 6; r++) {
            const res = await poet.runConsensusRound(`prev-${r}`, `data-${r}`, {
                simulatedClock: true,
                currentBlockHeight: r
            });
            if (prevWinner !== null) {
                assert.notEqual(
                    res.winner.validatorAddress,
                    prevWinner,
                    `Validator ${prevWinner} should be blocked by cooldown on consecutive round ${r}`
                );
            }
            const cCheck = poet.evaluateCTest(res.winner.validatorAddress, r + 1);
            assert.equal(cCheck.passed, false);
            prevWinner = res.winner.validatorAddress;
        }
    });
});

describe('Blockchain("poet") integration', () => {
    it('generates valid blocks, pays mining reward of 100, and passes validationCheck()', async () => {
        const poet = new ProofOfElapsedTime(null, {
            targetBlockTimeMs: 3000,
            minWaitMs: 300,
            maxWaitMs: 12000
        });
        const chain = new Blockchain('poet', poet);
        poet.registerNode('v1', { verified: true, hardwareModel: 'Intel SGX v2' });
        poet.registerNode('v2', { verified: true, hardwareModel: 'Intel TDX' });

        chain.createTransaction(new Transaction('alice', 'bob', 40));
        const r1 = await poet.runConsensusRound(chain.getLatestBlock().hash, 'd1', { simulatedClock: true });
        const b1 = chain.generateBlock(r1.winner.validatorAddress, r1.waitCertificate);
        assert.equal(b1.block, 1);
        assert.equal(b1.validator, r1.winner.validatorAddress);

        // Reward for block 1 miner is placed in pendingTransactions and settled in block 2
        assert.equal(chain.pendingTransactions.length, 1);
        assert.equal(chain.pendingTransactions[0].toAddress, r1.winner.validatorAddress);
        assert.equal(chain.pendingTransactions[0].amount, 100);

        const r2 = await poet.runConsensusRound(chain.getLatestBlock().hash, 'd2', { simulatedClock: true });
        chain.generateBlock(r2.winner.validatorAddress, r2.waitCertificate);

        assert.equal(chain.getBalanceOfAddress(r1.winner.validatorAddress), 100);
        assert.equal(chain.getBalanceOfAddress('alice'), -40);
        assert.equal(chain.getBalanceOfAddress('bob'), 40);
        assert.equal(chain.validationCheck(), true);
    });

    it('throws and does not append when given forged certificate or mismatched minerAddress', async () => {
        const poet = new ProofOfElapsedTime(null, { minWaitMs: 300 });
        const chain = new Blockchain('poet', poet);
        poet.registerNode('v1', { verified: true });
        poet.registerNode('v2', { verified: true });

        assert.throws(
            () => chain.generateBlock('rogue', { validatorAddress: 'rogue', signature: 'bad' }),
            /rejected/i
        );
        assert.equal(chain.chain.length, 1);

        const r1 = await poet.runConsensusRound(chain.getLatestBlock().hash, 'd1', { simulatedClock: true });
        const other = r1.winner.validatorAddress === 'v1' ? 'v2' : 'v1';
        assert.throws(
            () => chain.generateBlock(other, r1.waitCertificate),
            /does not match/i
        );
        assert.equal(chain.chain.length, 1);
    });

    it('validationCheck() returns false on tampered tx, waitCertificate, or previousHash link', async () => {
        const poet = new ProofOfElapsedTime(null, { minWaitMs: 300 });
        const chain = new Blockchain('poet', poet);
        poet.registerNode('v1', { verified: true });
        poet.registerNode('v2', { verified: true });

        chain.createTransaction(new Transaction('alice', 'bob', 25));
        const r1 = await poet.runConsensusRound(chain.getLatestBlock().hash, 'd1', { simulatedClock: true });
        chain.generateBlock(r1.winner.validatorAddress, r1.waitCertificate);
        const r2 = await poet.runConsensusRound(chain.getLatestBlock().hash, 'd2', { simulatedClock: true });
        chain.generateBlock(r2.winner.validatorAddress, r2.waitCertificate);

        assert.equal(chain.validationCheck(), true);

        // 1. Tampered transaction
        chain.chain[1].transactions[0].amount = 9999;
        assert.equal(chain.validationCheck(), false);
        chain.chain[1].transactions[0].amount = 25;
        assert.equal(chain.validationCheck(), true);

        // 2. Tampered waitCertificate
        chain.chain[2].waitCertificate.waitDurationMs += 100;
        assert.equal(chain.validationCheck(), false);
        chain.chain[2].waitCertificate.waitDurationMs -= 100;
        assert.equal(chain.validationCheck(), true);

        // 3. Broken previousHash link
        const origPrev = chain.chain[2].previousHash;
        chain.chain[2].previousHash = 'deadbeef'.repeat(8);
        assert.equal(chain.validationCheck(), false);
        chain.chain[2].previousHash = origPrev;
        assert.equal(chain.validationCheck(), true);
    });
});

describe('Participants.hardwareNodes()', () => {
    it('returns expected shape with both verified and unverified nodes', () => {
        const nodes = Participants.hardwareNodes();
        assert.ok(Array.isArray(nodes));
        assert.ok(nodes.length >= 4);

        for (const node of nodes) {
            assert.equal(typeof node.address, 'string');
            assert.equal(typeof node.hardwareModel, 'string');
            assert.equal(typeof node.verified, 'boolean');
        }

        const verified = nodes.filter((n) => n.verified);
        const unverified = nodes.filter((n) => !n.verified);
        assert.ok(verified.length >= 3);
        assert.ok(unverified.length >= 1);
    });
});

describe('CLI script regression tests', () => {
    const scripts = [
        'example-pow.js',
        'example-pos.js',
        'example-poa.js',
        'example-poet.js',
        'simulate-attacks.js'
    ];

    for (const script of scripts) {
        it(`${script} exits with status 0`, () => {
            const output = execFileSync('node', [script], {
                cwd: REPO_ROOT,
                encoding: 'utf8',
                timeout: 30000
            });
            assert.ok(output.length > 0, `${script} should produce stdout`);
        });
    }
});
