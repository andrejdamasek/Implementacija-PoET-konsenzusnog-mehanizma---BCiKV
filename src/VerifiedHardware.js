const crypto = require('crypto');

/**
 * Canonical SHA-256 hex digest representing the approved PoET enclave binary measurement (MRENCLAVE).
 */
const APPROVED_MRENCLAVE = crypto
    .createHash('sha256')
    .update('poet-enclave-v1.0.0-hyperledger-sawtooth-reference-binary')
    .digest('hex');

/**
 * Deterministically serializes JSON objects with recursively sorted keys
 * so cryptographic signatures remain independent of property insertion order.
 */
function canonicalStringify(value) {
    if (value === null || typeof value !== 'object') {
        return JSON.stringify(value);
    }
    if (Array.isArray(value)) {
        return '[' + value.map(canonicalStringify).join(',') + ']';
    }
    const keys = Object.keys(value).sort();
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalStringify(value[k])).join(',') + '}';
}

/**
 * Generates an ECDSA P-256 (prime256v1) keypair in PEM format.
 */
function generateP256KeyPair() {
    return crypto.generateKeyPairSync('ec', {
        namedCurve: 'prime256v1',
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
}

function getAttestationSigningPayload(cert) {
    return {
        enclaveId: cert.enclaveId,
        nodeAddress: cert.nodeAddress,
        hardwareModel: cert.hardwareModel,
        mrenclave: cert.mrenclave,
        enclavePublicKey: cert.enclavePublicKey,
        issuer: cert.issuer,
        issuedAt: cert.issuedAt
    };
}

function getWaitTimerSigningPayload(timer) {
    return {
        enclaveId: timer.enclaveId,
        validatorAddress: timer.validatorAddress,
        hardwareModel: timer.hardwareModel,
        mrenclave: timer.mrenclave,
        previousBlockHash: timer.previousBlockHash,
        waitDurationMs: timer.waitDurationMs,
        localMeanWaitTimeMs: timer.localMeanWaitTimeMs,
        createdAt: timer.createdAt,
        nonce: timer.nonce
    };
}

function getWaitCertificateSigningPayload(cert) {
    return {
        enclaveId: cert.enclaveId,
        validatorAddress: cert.validatorAddress,
        hardwareModel: cert.hardwareModel,
        mrenclave: cert.mrenclave,
        previousBlockHash: cert.previousBlockHash,
        blockDataHash: cert.blockDataHash,
        waitDurationMs: cert.waitDurationMs,
        elapsedMs: cert.elapsedMs,
        localMeanWaitTimeMs: cert.localMeanWaitTimeMs,
        issuedAt: cert.issuedAt
    };
}

function signCanonical(payload, privateKeyPem) {
    const data = Buffer.from(canonicalStringify(payload), 'utf8');
    return crypto.sign('sha256', data, privateKeyPem).toString('hex');
}

function verifyCanonical(payload, signatureHex, publicKeyPem) {
    try {
        if (!signatureHex || typeof signatureHex !== 'string' || !publicKeyPem || typeof publicKeyPem !== 'string') {
            return false;
        }
        const data = Buffer.from(canonicalStringify(payload), 'utf8');
        const sig = Buffer.from(signatureHex, 'hex');
        if (sig.length === 0) {
            return false;
        }
        return crypto.verify('sha256', data, publicKeyPem, sig);
    } catch (_err) {
        return false;
    }
}

/**
 * Simulated hardware manufacturer / Intel Attestation Service (IAS) Root CA.
 * Signs enclave attestation certificates, tracks approved MRENCLAVE digests,
 * and maintains an enclave revocation list.
 */
class HardwareAuthority {
    constructor(name = 'Intel Attestation Service (Simulated Root CA)') {
        this.name = name;
        const { publicKey, privateKey } = generateP256KeyPair();
        this.publicKey = publicKey;
        this.privateKey = privateKey;
        this.approvedMrEnclaves = new Set([APPROVED_MRENCLAVE]);
        this.revokedEnclaves = new Set();
        this.revocationReasons = new Map();
        this.issuedAttestations = new Map();
    }

    /**
     * Issues a root-CA-signed attestation certificate for an enclave.
     * Signs the enclave's actual reported measurement so verification checks
     * signature validity, MRENCLAVE approval, and revocation independently.
     */
    issueAttestation(enclaveInfo) {
        if (!enclaveInfo || !enclaveInfo.enclaveId || !enclaveInfo.nodeAddress || !enclaveInfo.enclavePublicKey) {
            throw new Error('enclaveInfo must include enclaveId, nodeAddress, and enclavePublicKey');
        }

        const payload = {
            enclaveId: enclaveInfo.enclaveId,
            nodeAddress: enclaveInfo.nodeAddress,
            hardwareModel: enclaveInfo.hardwareModel || 'Intel SGX v2',
            mrenclave: enclaveInfo.mrenclave,
            enclavePublicKey: enclaveInfo.enclavePublicKey,
            issuer: this.name,
            issuedAt: new Date().toISOString()
        };

        const authoritySignature = signCanonical(payload, this.privateKey);
        const certificate = {
            ...payload,
            authorityPublicKey: this.publicKey,
            authoritySignature
        };

        this.issuedAttestations.set(payload.enclaveId, certificate);
        return certificate;
    }

    /**
     * Adds an enclave ID to the hardware revocation list.
     */
    revokeEnclave(enclaveId, reason = 'Compromised TEE enclave') {
        this.revokedEnclaves.add(enclaveId);
        this.revocationReasons.set(enclaveId, reason);
        return true;
    }

    /**
     * Checks whether an enclave ID has been revoked.
     */
    isRevoked(enclaveId) {
        return this.revokedEnclaves.has(enclaveId);
    }

    /**
     * Verifies an attestation certificate against this Root CA's public key,
     * approved MRENCLAVE measurements, and the revocation list.
     */
    verifyAttestation(attestationCertificate) {
        const checks = {
            certificatePresent: false,
            signatureValid: false,
            mrenclaveMatch: false,
            notRevoked: false
        };

        if (
            !attestationCertificate ||
            typeof attestationCertificate !== 'object' ||
            !attestationCertificate.enclaveId ||
            !attestationCertificate.nodeAddress ||
            !attestationCertificate.enclavePublicKey ||
            !attestationCertificate.mrenclave ||
            !attestationCertificate.authoritySignature
        ) {
            return {
                valid: false,
                reason: 'Missing or malformed attestation certificate',
                checks
            };
        }

        checks.certificatePresent = true;

        // Verify strictly against the trusted CA public key, never the cert's self-reported key.
        checks.signatureValid = verifyCanonical(
            getAttestationSigningPayload(attestationCertificate),
            attestationCertificate.authoritySignature,
            this.publicKey
        );

        checks.mrenclaveMatch = this.approvedMrEnclaves.has(attestationCertificate.mrenclave);
        checks.notRevoked = !this.isRevoked(attestationCertificate.enclaveId);

        if (!checks.signatureValid) {
            return {
                valid: false,
                reason: 'Attestation certificate signature is not trusted by HardwareAuthority',
                checks
            };
        }
        if (!checks.mrenclaveMatch) {
            return {
                valid: false,
                reason: `Unapproved MRENCLAVE measurement: ${attestationCertificate.mrenclave.slice(0, 12)}...`,
                checks
            };
        }
        if (!checks.notRevoked) {
            const revReason = this.revocationReasons.get(attestationCertificate.enclaveId);
            return {
                valid: false,
                reason: revReason
                    ? `Enclave ${attestationCertificate.enclaveId} is revoked (${revReason})`
                    : `Enclave ${attestationCertificate.enclaveId} is revoked`,
                checks
            };
        }

        return {
            valid: true,
            reason: 'Attestation verified by trusted HardwareAuthority',
            checks
        };
    }
}

/**
 * Simulated Trusted Execution Environment (TEE) enclave bound to a validator node.
 * Holds an enclave-generated ECDSA P-256 keypair and creates signed WaitTimers
 * and WaitCertificates.
 */
class TEEEnclave {
    constructor(options = {}) {
        const {
            nodeAddress,
            enclaveId,
            hardwareModel,
            mrenclave,
            verified = true,
            compromised = false,
            timerBiasFactor = 1.0,
            hardwareAuthority = null
        } = options;

        this.nodeAddress = nodeAddress || 'unknown-node';
        this.verified = Boolean(verified);
        this.compromised = Boolean(compromised);
        this.timerBiasFactor = typeof timerBiasFactor === 'number' ? timerBiasFactor : 1.0;
        this.hardwareModel = hardwareModel || (this.verified ? 'Intel SGX v2' : 'Unverified Commodity CPU');
        this.enclaveId = enclaveId || 'TEE-' + crypto.randomBytes(4).toString('hex').toUpperCase();
        this.mrenclave = mrenclave !== undefined
            ? mrenclave
            : (this.verified
                ? APPROVED_MRENCLAVE
                : crypto.createHash('sha256').update(`untrusted-enclave-${this.nodeAddress}`).digest('hex'));

        const { publicKey, privateKey } = generateP256KeyPair();
        this.publicKey = publicKey;
        this.privateKey = privateKey;

        if (Object.prototype.hasOwnProperty.call(options, 'attestationCertificate')) {
            this.attestationCertificate = options.attestationCertificate;
        } else if (this.verified && hardwareAuthority) {
            this.attestationCertificate = hardwareAuthority.issueAttestation({
                enclaveId: this.enclaveId,
                nodeAddress: this.nodeAddress,
                hardwareModel: this.hardwareModel,
                mrenclave: this.mrenclave,
                enclavePublicKey: this.publicKey
            });
        } else {
            // Self-signed attestation mimics an unverified node forging hardware credentials.
            const selfPayload = {
                enclaveId: this.enclaveId,
                nodeAddress: this.nodeAddress,
                hardwareModel: this.hardwareModel,
                mrenclave: this.mrenclave,
                enclavePublicKey: this.publicKey,
                issuer: `Self-Signed (${this.nodeAddress})`,
                issuedAt: new Date().toISOString()
            };
            this.attestationCertificate = {
                ...selfPayload,
                authorityPublicKey: this.publicKey,
                authoritySignature: signCanonical(selfPayload, this.privateKey)
            };
        }
    }

    /**
     * Draws an exponentially distributed wait timer bound to previousBlockHash
     * and signs the canonical timer payload with the enclave's private key.
     */
    createWaitTimer(previousBlockHash, localMeanWaitTimeMs, options = {}) {
        const minWaitMs = options.minWaitMs !== undefined ? options.minWaitMs : 500;
        const maxWaitMs = options.maxWaitMs !== undefined ? options.maxWaitMs : 60000;

        let waitDurationMs;
        if (options.forgedWaitMs !== undefined) {
            waitDurationMs = options.forgedWaitMs;
        } else {
            const rawU = crypto.randomBytes(6).readUIntBE(0, 6) / 0x1000000000000;
            const u = Math.min(1 - 1e-12, Math.max(1e-12, rawU));
            let sample = -localMeanWaitTimeMs * Math.log(1 - u);
            if (this.compromised) {
                sample *= this.timerBiasFactor;
            }
            waitDurationMs = Math.min(maxWaitMs, Math.max(minWaitMs, Math.round(sample)));
        }

        const payload = {
            enclaveId: this.enclaveId,
            validatorAddress: this.nodeAddress,
            hardwareModel: this.hardwareModel,
            mrenclave: this.mrenclave,
            previousBlockHash,
            waitDurationMs,
            localMeanWaitTimeMs,
            createdAt: Date.now(),
            nonce: crypto.randomBytes(8).toString('hex')
        };

        return {
            ...payload,
            signature: signCanonical(payload, this.privateKey)
        };
    }

    /**
     * Produces a signed WaitCertificate proving the wait timer elapsed.
     * Honest enclaves refuse to issue a certificate before waitDurationMs has elapsed.
     */
    createWaitCertificate(waitTimer, blockDataHash, elapsedMs, options = {}) {
        if (!waitTimer || typeof waitTimer !== 'object') {
            throw new Error('Valid waitTimer is required to create a WaitCertificate');
        }

        const canBypassElapsed = this.compromised || !this.verified || Boolean(options.bypassElapsedCheck);
        if (!canBypassElapsed && elapsedMs < waitTimer.waitDurationMs) {
            throw new Error(
                `Enclave refused WaitCertificate: elapsed ${elapsedMs}ms < required ${waitTimer.waitDurationMs}ms`
            );
        }

        const signingPayload = {
            enclaveId: this.enclaveId,
            validatorAddress: this.nodeAddress,
            hardwareModel: this.hardwareModel,
            mrenclave: this.mrenclave,
            previousBlockHash: waitTimer.previousBlockHash,
            blockDataHash,
            waitDurationMs: waitTimer.waitDurationMs,
            elapsedMs,
            localMeanWaitTimeMs: waitTimer.localMeanWaitTimeMs,
            issuedAt: Date.now()
        };

        return {
            ...signingPayload,
            attestationCertificate: this.attestationCertificate,
            signature: signCanonical(signingPayload, this.privateKey)
        };
    }
}

/**
 * Cryptographically verifies a PoET WaitCertificate against the trusted
 * HardwareAuthority, expected previous block hash, wait bounds, and enclave signature.
 */
function verifyWaitCertificate(waitCertificate, expectedPrevHash, hardwareAuthority, options = {}) {
    const minWaitMs = options.minWaitMs !== undefined ? options.minWaitMs : 500;
    const maxWaitMs = options.maxWaitMs !== undefined ? options.maxWaitMs : null;

    const checks = {
        hardwareAttestation: false,
        mrenclaveMatch: false,
        signatureValid: false,
        prevHashBound: false,
        elapsedTimeValid: false
    };

    if (!waitCertificate || typeof waitCertificate !== 'object') {
        return {
            valid: false,
            reason: 'Missing or invalid waitCertificate object',
            checks
        };
    }

    if (!hardwareAuthority || typeof hardwareAuthority.verifyAttestation !== 'function') {
        return {
            valid: false,
            reason: 'Missing trusted HardwareAuthority instance',
            checks
        };
    }

    const attCert = waitCertificate.attestationCertificate;
    const attResult = hardwareAuthority.verifyAttestation(attCert);

    const identityBound = Boolean(
        attCert &&
        waitCertificate.enclaveId === attCert.enclaveId &&
        waitCertificate.validatorAddress === attCert.nodeAddress &&
        waitCertificate.hardwareModel === attCert.hardwareModel &&
        waitCertificate.mrenclave === attCert.mrenclave
    );

    checks.hardwareAttestation = attResult.valid && identityBound;
    checks.mrenclaveMatch = Boolean(
        attResult.checks.mrenclaveMatch &&
        attCert &&
        waitCertificate.mrenclave === attCert.mrenclave
    );

    checks.prevHashBound = Boolean(
        typeof expectedPrevHash === 'string' &&
        expectedPrevHash.length > 0 &&
        waitCertificate.previousBlockHash === expectedPrevHash
    );

    const waitDurationMs = waitCertificate.waitDurationMs;
    const elapsedMs = waitCertificate.elapsedMs;
    const boundsOk =
        typeof waitDurationMs === 'number' &&
        Number.isFinite(waitDurationMs) &&
        typeof elapsedMs === 'number' &&
        Number.isFinite(elapsedMs) &&
        waitDurationMs >= minWaitMs &&
        (maxWaitMs === null || waitDurationMs <= maxWaitMs) &&
        elapsedMs >= waitDurationMs;
    checks.elapsedTimeValid = boundsOk;

    if (attCert && attCert.enclavePublicKey) {
        checks.signatureValid = verifyCanonical(
            getWaitCertificateSigningPayload(waitCertificate),
            waitCertificate.signature,
            attCert.enclavePublicKey
        );
    }

    const valid =
        checks.hardwareAttestation &&
        checks.mrenclaveMatch &&
        checks.signatureValid &&
        checks.prevHashBound &&
        checks.elapsedTimeValid;

    let reason = 'Valid PoET wait certificate verified against trusted hardware';
    if (!valid) {
        if (!attResult.valid) {
            reason = attResult.reason;
        } else if (!identityBound) {
            reason = 'WaitCertificate identity fields do not match attestation certificate';
        } else if (!checks.mrenclaveMatch) {
            reason = 'MRENCLAVE measurement mismatch';
        } else if (!checks.prevHashBound) {
            reason = `Previous block hash mismatch (expected ${String(expectedPrevHash).slice(0, 12)}..., got ${String(waitCertificate.previousBlockHash).slice(0, 12)}...)`;
        } else if (!checks.elapsedTimeValid) {
            if (typeof waitDurationMs !== 'number' || !Number.isFinite(waitDurationMs)) {
                reason = 'Invalid waitDurationMs value';
            } else if (waitDurationMs < minWaitMs) {
                reason = `Wait duration ${waitDurationMs}ms is below minimum allowed ${minWaitMs}ms`;
            } else if (maxWaitMs !== null && waitDurationMs > maxWaitMs) {
                reason = `Wait duration ${waitDurationMs}ms exceeds maximum allowed ${maxWaitMs}ms`;
            } else {
                reason = `Elapsed time ${elapsedMs}ms is less than required wait duration ${waitDurationMs}ms`;
            }
        } else if (!checks.signatureValid) {
            reason = 'WaitCertificate ECDSA signature verification failed';
        }
    }

    return { valid, reason, checks };
}

module.exports = {
    APPROVED_MRENCLAVE,
    HardwareAuthority,
    TEEEnclave,
    verifyWaitCertificate,
    canonicalStringify,
    getWaitTimerSigningPayload,
    getWaitCertificateSigningPayload
};
