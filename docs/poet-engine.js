/**
 * Proof of Elapsed Time (PoET) + Verified Hardware (TEE) Browser Engine
 * Uses Web Crypto API (ECDSA P-256 + SHA-256) when in a secure context
 * (HTTPS or http://localhost), with a clearly-flagged pure-JS fallback
 * so the app never crashes on plain HTTP or file:// origins.
 *
 * Exposes global `window.PoETLab`.
 */
(function (global) {
  'use strict';

  // Canonical SHA-256 digest representing the approved PoET enclave binary (MRENCLAVE).
  const APPROVED_MRENCLAVE =
    '7f3c9b2e1a4d60f8c5e2a9b4d710f3c68e2b5a9d4c1f7e0b3a6d9c2f5e8a1b4c';
  const ROGUE_MRENCLAVE =
    'deadbeef00112233445566778899aabbccddeeff00112233445566778899aabb';

  const HARDWARE_PROFILES = {
    'Intel SGX v2': {
      label: 'Intel SGX v2',
      shortCode: 'SGX',
      verified: true,
      compromised: false,
      timerBiasFactor: 1.0,
      mrenclave: APPROVED_MRENCLAVE,
      description: 'Attested enclave with hardware-protected monotonic timer & sealing key.'
    },
    'Intel TDX': {
      label: 'Intel TDX',
      shortCode: 'TDX',
      verified: true,
      compromised: false,
      timerBiasFactor: 1.0,
      mrenclave: APPROVED_MRENCLAVE,
      description: 'Trust Domain Extensions confidential VM with remote attestation quote.'
    },
    'AMD SEV-SNP': {
      label: 'AMD SEV-SNP',
      shortCode: 'SEV',
      verified: true,
      compromised: false,
      timerBiasFactor: 1.0,
      mrenclave: APPROVED_MRENCLAVE,
      description: 'Secure Encrypted Virtualization with signed hardware attestation report.'
    },
    'Unverified Commodity CPU': {
      label: 'Unverified Commodity CPU',
      shortCode: 'CPU',
      verified: false,
      compromised: false,
      timerBiasFactor: 1.0,
      mrenclave: ROGUE_MRENCLAVE,
      description: 'Standard CPU without trusted execution environment or CA attestation.'
    },
    'Compromised TEE (Rigged RNG)': {
      label: 'Compromised TEE (Rigged RNG)',
      shortCode: 'SGX*',
      verified: true,
      compromised: true,
      timerBiasFactor: 0.1,
      mrenclave: APPROVED_MRENCLAVE,
      description: 'Valid CA-attested enclave whose internal wait RNG is compromised (10x faster).'
    }
  };

  // Detect Web Crypto subtle availability (requires HTTPS or localhost).
  const HAS_SUBTLE =
    typeof global.crypto !== 'undefined' &&
    typeof global.crypto.subtle !== 'undefined' &&
    typeof global.crypto.subtle.digest === 'function' &&
    typeof global.crypto.subtle.generateKey === 'function';

  // ---------------------------------------------------------------------------
  // Encoding & Canonical Serialization Helpers
  // ---------------------------------------------------------------------------

  const textEncoder = new TextEncoder();

  function canonicalJSON(value) {
    if (value === null || typeof value !== 'object') {
      return JSON.stringify(value);
    }
    if (Array.isArray(value)) {
      return '[' + value.map(canonicalJSON).join(',') + ']';
    }
    const keys = Object.keys(value).sort();
    return (
      '{' +
      keys
        .filter((k) => value[k] !== undefined)
        .map((k) => JSON.stringify(k) + ':' + canonicalJSON(value[k]))
        .join(',') +
      '}'
    );
  }

  function bytesToHex(buffer) {
    const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    let hex = '';
    for (let i = 0; i < bytes.length; i++) {
      hex += bytes[i].toString(16).padStart(2, '0');
    }
    return hex;
  }

  function hexToBytes(hex) {
    const clean = String(hex || '').replace(/^0x/, '');
    const len = Math.floor(clean.length / 2);
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16) || 0;
    }
    return out;
  }

  function randomHex(byteCount) {
    const bytes = new Uint8Array(byteCount);
    if (global.crypto && typeof global.crypto.getRandomValues === 'function') {
      global.crypto.getRandomValues(bytes);
    } else {
      for (let i = 0; i < byteCount; i++) {
        bytes[i] = Math.floor(Math.random() * 256);
      }
    }
    return bytesToHex(bytes);
  }

  // ---------------------------------------------------------------------------
  // Pure-JS SHA-256 fallback (standard FIPS 180-4) so hashes stay real even
  // when Web Crypto API is blocked on non-secure HTTP origins.
  // ---------------------------------------------------------------------------

  const SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];

  function rotr(x, n) {
    return (x >>> n) | (x << (32 - n));
  }

  function sha256FallbackHex(message) {
    const msg = textEncoder.encode(String(message));
    const bitLen = msg.length * 8;
    const paddedLen = Math.ceil((msg.length + 9) / 64) * 64;
    const buf = new Uint8Array(paddedLen);
    buf.set(msg);
    buf[msg.length] = 0x80;
    const view = new DataView(buf.buffer);
    view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(paddedLen - 4, bitLen >>> 0, false);

    let h0 = 0x6a09e667;
    let h1 = 0xbb67ae85;
    let h2 = 0x3c6ef372;
    let h3 = 0xa54ff53a;
    let h4 = 0x510e527f;
    let h5 = 0x9b05688c;
    let h6 = 0x1f83d9ab;
    let h7 = 0x5be0cd19;
    const w = new Uint32Array(64);

    for (let offset = 0; offset < paddedLen; offset += 64) {
      for (let i = 0; i < 16; i++) {
        w[i] = view.getUint32(offset + i * 4, false);
      }
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0;
      h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0;
      h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }

    return [h0, h1, h2, h3, h4, h5, h6, h7]
      .map((v) => v.toString(16).padStart(8, '0'))
      .join('');
  }

  async function sha256Hex(message) {
    const str = typeof message === 'string' ? message : canonicalJSON(message);
    if (HAS_SUBTLE) {
      const digest = await global.crypto.subtle.digest(
        'SHA-256',
        textEncoder.encode(str)
      );
      return bytesToHex(digest);
    }
    return sha256FallbackHex(str);
  }

  // ---------------------------------------------------------------------------
  // ECDSA P-256 Key Generation, Signing, Verification (with clear fallback)
  // ---------------------------------------------------------------------------

  async function generateKeyPair() {
    if (HAS_SUBTLE) {
      const keyPair = await global.crypto.subtle.generateKey(
        { name: 'ECDSA', namedCurve: 'P-256' },
        true,
        ['sign', 'verify']
      );
      const publicKeyJwk = await global.crypto.subtle.exportKey(
        'jwk',
        keyPair.publicKey
      );
      const rawPub = await global.crypto.subtle.exportKey('raw', keyPair.publicKey);
      const publicKeyHex = bytesToHex(rawPub);
      return {
        privateKey: keyPair.privateKey,
        publicKey: keyPair.publicKey,
        publicKeyJwk,
        publicKeyHex,
        algorithm: 'ECDSA-P256-SHA256',
        fallbackMode: false
      };
    }

    // Fallback shim for insecure origins (e.g. plain HTTP LAN IP or file://)
    const secret = randomHex(32);
    const pub = sha256FallbackHex('FALLBACK_PUB:' + secret);
    return {
      privateKey: { fallbackSecret: secret, fallbackPub: pub },
      publicKey: { fallbackPub: pub },
      publicKeyJwk: { kty: 'FALLBACK', crv: 'SHA256-SIM', x: pub },
      publicKeyHex: pub,
      algorithm: 'FALLBACK-HASH-SHIM',
      fallbackMode: true
    };
  }

  async function signPayload(keyPair, payload) {
    const str = typeof payload === 'string' ? payload : canonicalJSON(payload);
    if (HAS_SUBTLE && !keyPair.fallbackMode) {
      const sigBuf = await global.crypto.subtle.sign(
        { name: 'ECDSA', hash: { name: 'SHA-256' } },
        keyPair.privateKey,
        textEncoder.encode(str)
      );
      return bytesToHex(sigBuf);
    }
    const pub = keyPair.publicKeyHex;
    const tag = sha256FallbackHex('FALLBACK_SIG|' + pub + '|' + str);
    return 'fb' + tag;
  }

  async function verifySignature(publicKeyJwk, payload, signatureHex) {
    if (!publicKeyJwk || !signatureHex) return false;
    const str = typeof payload === 'string' ? payload : canonicalJSON(payload);
    if (HAS_SUBTLE && publicKeyJwk.kty === 'EC') {
      try {
        const imported = await global.crypto.subtle.importKey(
          'jwk',
          publicKeyJwk,
          { name: 'ECDSA', namedCurve: 'P-256' },
          false,
          ['verify']
        );
        return await global.crypto.subtle.verify(
          { name: 'ECDSA', hash: { name: 'SHA-256' } },
          imported,
          hexToBytes(signatureHex),
          textEncoder.encode(str)
        );
      } catch (_err) {
        return false;
      }
    }
    if (publicKeyJwk.kty === 'FALLBACK' && signatureHex.startsWith('fb')) {
      const expected = 'fb' + sha256FallbackHex('FALLBACK_SIG|' + publicKeyJwk.x + '|' + str);
      return signatureHex === expected;
    }
    return false;
  }

  // ---------------------------------------------------------------------------
  // Canonical Certificate Payload Builders
  // ---------------------------------------------------------------------------

  function attestationPayload(cert) {
    return canonicalJSON({
      certId: cert.certId,
      enclaveId: cert.enclaveId,
      enclavePublicKeyHex: cert.enclavePublicKeyHex,
      expiresAt: cert.expiresAt,
      hardwareModel: cert.hardwareModel,
      issuedAt: cert.issuedAt,
      issuer: cert.issuer,
      mrenclave: cert.mrenclave,
      nodeAddress: cert.nodeAddress
    });
  }

  function timerPayload(timer) {
    return canonicalJSON({
      enclaveId: timer.enclaveId,
      localMeanWaitTimeMs: timer.localMeanWaitTimeMs,
      mrenclave: timer.mrenclave,
      previousBlockHash: timer.previousBlockHash,
      validatorAddress: timer.validatorAddress,
      waitDurationMs: timer.waitDurationMs
    });
  }

  function waitCertificatePayload(cert) {
    return canonicalJSON({
      blockDataHash: cert.blockDataHash,
      elapsedMs: cert.elapsedMs,
      enclaveId: cert.enclaveId,
      hardwareModel: cert.hardwareModel,
      issuedAt: cert.issuedAt,
      localMeanWaitTimeMs: cert.localMeanWaitTimeMs,
      mrenclave: cert.mrenclave,
      previousBlockHash: cert.previousBlockHash,
      validatorAddress: cert.validatorAddress,
      waitDurationMs: cert.waitDurationMs
    });
  }

  // ---------------------------------------------------------------------------
  // HardwareAuthority (Simulated Intel Attestation Service / Root CA)
  // ---------------------------------------------------------------------------

  class HardwareAuthority {
    constructor(name, keyPair) {
      this.name = name;
      this.keyPair = keyPair;
      this.revokedEnclaves = new Map(); // enclaveId -> { reason, revokedAt }
      this.issuedCount = 0;
    }

    static async create(name = 'Intel Attestation Service (IAS) Root CA') {
      const keyPair = await generateKeyPair();
      return new HardwareAuthority(name, keyPair);
    }

    async issueAttestation(enclaveInfo) {
      this.issuedCount += 1;
      const now = Date.now();
      const cert = {
        certId: 'IAS-' + now.toString(36).toUpperCase() + '-' + String(this.issuedCount).padStart(3, '0'),
        issuer: this.name,
        enclaveId: enclaveInfo.enclaveId,
        nodeAddress: enclaveInfo.nodeAddress,
        hardwareModel: enclaveInfo.hardwareModel,
        mrenclave: enclaveInfo.mrenclave,
        enclavePublicKeyJwk: enclaveInfo.publicKeyJwk,
        enclavePublicKeyHex: enclaveInfo.publicKeyHex,
        caPublicKeyHex: this.keyPair.publicKeyHex,
        issuedAt: now,
        expiresAt: now + 365 * 24 * 60 * 60 * 1000,
        algorithm: this.keyPair.algorithm,
        fallbackMode: this.keyPair.fallbackMode
      };
      cert.caSignature = await signPayload(this.keyPair, attestationPayload(cert));
      return cert;
    }

    revokeEnclave(enclaveId, reason = 'Manual revocation by CA / operator') {
      this.revokedEnclaves.set(enclaveId, { reason, revokedAt: Date.now() });
    }

    unrevokeEnclave(enclaveId) {
      this.revokedEnclaves.delete(enclaveId);
    }

    isRevoked(enclaveId) {
      return this.revokedEnclaves.has(enclaveId);
    }

    getRevocationInfo(enclaveId) {
      return this.revokedEnclaves.get(enclaveId) || null;
    }

    async verifyAttestation(cert) {
      if (!cert || typeof cert !== 'object' || !cert.caSignature || !cert.enclaveId) {
        return {
          valid: false,
          reason: 'Missing or malformed hardware attestation certificate',
          checks: {
            formatValid: false,
            caSignatureValid: false,
            mrenclaveApproved: false,
            notRevoked: false
          }
        };
      }

      const caSignatureValid = await verifySignature(
        this.keyPair.publicKeyJwk,
        attestationPayload(cert),
        cert.caSignature
      );
      const mrenclaveApproved = cert.mrenclave === APPROVED_MRENCLAVE;
      const notRevoked = !this.isRevoked(cert.enclaveId);

      let reason = 'Valid hardware attestation certificate';
      if (!caSignatureValid) {
        reason = 'Attestation CA signature invalid (self-signed or unverified CPU)';
      } else if (!mrenclaveApproved) {
        reason = 'MRENCLAVE measurement mismatch (unauthorized enclave binary)';
      } else if (!notRevoked) {
        const rev = this.getRevocationInfo(cert.enclaveId);
        reason = 'Enclave revoked: ' + (rev ? rev.reason : 'CA revocation list');
      }

      return {
        valid: caSignatureValid && mrenclaveApproved && notRevoked,
        reason,
        checks: {
          formatValid: true,
          caSignatureValid,
          mrenclaveApproved,
          notRevoked
        }
      };
    }
  }

  // ---------------------------------------------------------------------------
  // TEEEnclave
  // ---------------------------------------------------------------------------

  class TEEEnclave {
    constructor(config) {
      this.nodeAddress = config.nodeAddress;
      this.enclaveId = config.enclaveId;
      this.hardwareModel = config.hardwareModel;
      this.shortCode = config.shortCode;
      this.mrenclave = config.mrenclave;
      this.verified = Boolean(config.verified);
      this.compromised = Boolean(config.compromised);
      this.timerBiasFactor =
        typeof config.timerBiasFactor === 'number' ? config.timerBiasFactor : 1.0;
      this.keyPair = config.keyPair;
      this.attestationCertificate = config.attestationCertificate;

      // Runtime network state
      this.active = true;
      this.quarantined = false;
      this.quarantineReason = null;
      this.wins = 0;
      this.roundsParticipated = 0;
      this.expectedWins = 0;
      this.varianceSum = 0;
      this.lastWonHeight = -1;
      this.lastWaitMs = null;
      this.lastZScore = 0;
      this.isRogue = Boolean(config.isRogue);
    }

    static async create(nodeAddress, authority, options = {}) {
      const profileName = options.hardwareModel || 'Intel SGX v2';
      const profile = HARDWARE_PROFILES[profileName] || HARDWARE_PROFILES['Intel SGX v2'];
      const verified =
        options.verified !== undefined ? Boolean(options.verified) : profile.verified;
      const compromised =
        options.compromised !== undefined
          ? Boolean(options.compromised)
          : profile.compromised;
      const timerBiasFactor =
        typeof options.timerBiasFactor === 'number'
          ? options.timerBiasFactor
          : profile.timerBiasFactor;
      const mrenclave =
        options.mrenclave ||
        (verified ? APPROVED_MRENCLAVE : ROGUE_MRENCLAVE);

      const keyPair = await generateKeyPair();
      const enclaveId =
        'ENC-' + (await sha256Hex(nodeAddress + ':' + keyPair.publicKeyHex)).slice(0, 12).toUpperCase();

      let attestationCertificate;
      if (verified) {
        attestationCertificate = await authority.issueAttestation({
          enclaveId,
          nodeAddress,
          hardwareModel: profileName,
          mrenclave,
          publicKeyJwk: keyPair.publicKeyJwk,
          publicKeyHex: keyPair.publicKeyHex
        });
      } else {
        // Self-signed certificate from unverified hardware — will fail CA verification!
        const selfCert = {
          certId: 'SELF-' + randomHex(4).toUpperCase(),
          issuer: 'SELF-SIGNED (Untrusted)',
          enclaveId,
          nodeAddress,
          hardwareModel: profileName,
          mrenclave,
          enclavePublicKeyJwk: keyPair.publicKeyJwk,
          enclavePublicKeyHex: keyPair.publicKeyHex,
          caPublicKeyHex: keyPair.publicKeyHex,
          issuedAt: Date.now(),
          expiresAt: Date.now() + 365 * 24 * 60 * 60 * 1000,
          algorithm: keyPair.algorithm,
          fallbackMode: keyPair.fallbackMode
        };
        selfCert.caSignature = await signPayload(keyPair, attestationPayload(selfCert));
        attestationCertificate = selfCert;
      }

      return new TEEEnclave({
        nodeAddress,
        enclaveId,
        hardwareModel: profileName,
        shortCode: profile.shortCode,
        mrenclave,
        verified,
        compromised,
        timerBiasFactor,
        keyPair,
        attestationCertificate,
        isRogue: Boolean(options.isRogue)
      });
    }

    async createWaitTimer(previousBlockHash, localMeanWaitTimeMs, options = {}) {
      const minWaitMs = options.minWaitMs !== undefined ? options.minWaitMs : 500;
      const maxWaitMs = options.maxWaitMs !== undefined ? options.maxWaitMs : 60000;

      let waitDurationMs;
      let forged = false;
      if (typeof options.forgedWaitMs === 'number') {
        waitDurationMs = Math.max(10, Math.round(options.forgedWaitMs));
        forged = true;
      } else {
        const u = Math.min(0.999999, Math.max(0.000001, Math.random()));
        const raw = -localMeanWaitTimeMs * Math.log(1 - u);
        const scaled = this.compromised ? raw * this.timerBiasFactor : raw;
        if (this.compromised) {
          // Rigged TEE may still respect minWaitMs so it bypasses simple floor checks
          // and must be caught statistically by the Sawtooth z-test!
          waitDurationMs = Math.round(Math.min(maxWaitMs, Math.max(minWaitMs, scaled)));
        } else {
          waitDurationMs = Math.round(Math.min(maxWaitMs, Math.max(minWaitMs, scaled)));
        }
      }

      const timer = {
        enclaveId: this.enclaveId,
        validatorAddress: this.nodeAddress,
        hardwareModel: this.hardwareModel,
        mrenclave: this.mrenclave,
        previousBlockHash,
        localMeanWaitTimeMs: Math.round(localMeanWaitTimeMs),
        waitDurationMs,
        forged,
        createdAt: Date.now()
      };
      timer.signature = await signPayload(this.keyPair, timerPayload(timer));
      return timer;
    }

    async createWaitCertificate(waitTimer, blockDataHash, elapsedMs) {
      const cert = {
        enclaveId: this.enclaveId,
        validatorAddress: this.nodeAddress,
        hardwareModel: this.hardwareModel,
        shortCode: this.shortCode,
        mrenclave: this.mrenclave,
        previousBlockHash: waitTimer.previousBlockHash,
        blockDataHash,
        waitDurationMs: waitTimer.waitDurationMs,
        elapsedMs: Math.round(elapsedMs),
        localMeanWaitTimeMs: waitTimer.localMeanWaitTimeMs,
        issuedAt: Date.now(),
        timerSignature: waitTimer.signature,
        attestationCertificate: this.attestationCertificate,
        algorithm: this.keyPair.algorithm,
        fallbackMode: this.keyPair.fallbackMode
      };
      cert.signature = await signPayload(this.keyPair, waitCertificatePayload(cert));
      return cert;
    }
  }

  // ---------------------------------------------------------------------------
  // Cryptographic WaitCertificate Verifier
  // ---------------------------------------------------------------------------

  async function verifyWaitCertificate(cert, expectedPrevHash, authority, options = {}) {
    const minWaitMs = options.minWaitMs !== undefined ? options.minWaitMs : 500;
    const maxWaitMs = options.maxWaitMs !== undefined ? options.maxWaitMs : 120000;

    if (!cert || typeof cert !== 'object' || !cert.attestationCertificate) {
      return {
        valid: false,
        reason: 'Missing WaitCertificate or hardware attestation',
        checks: {
          hardwareAttestation: false,
          mrenclaveMatch: false,
          notRevoked: false,
          prevHashBound: false,
          elapsedTimeValid: false,
          signatureValid: false
        }
      };
    }

    const attResult = await authority.verifyAttestation(cert.attestationCertificate);
    const hardwareAttestation = attResult.checks.caSignatureValid;
    const mrenclaveMatch =
      attResult.checks.mrenclaveApproved && cert.mrenclave === APPROVED_MRENCLAVE;
    const notRevoked = attResult.checks.notRevoked && !authority.isRevoked(cert.enclaveId);
    const prevHashBound = cert.previousBlockHash === expectedPrevHash;
    const elapsedTimeValid =
      typeof cert.waitDurationMs === 'number' &&
      typeof cert.elapsedMs === 'number' &&
      cert.elapsedMs >= cert.waitDurationMs &&
      cert.waitDurationMs >= minWaitMs &&
      cert.waitDurationMs <= maxWaitMs;
    const signatureValid = await verifySignature(
      cert.attestationCertificate.enclavePublicKeyJwk,
      waitCertificatePayload(cert),
      cert.signature
    );

    const valid =
      hardwareAttestation &&
      mrenclaveMatch &&
      notRevoked &&
      prevHashBound &&
      elapsedTimeValid &&
      signatureValid;

    let reason = 'Valid PoET WaitCertificate & verified TEE attestation';
    if (!hardwareAttestation) {
      reason = 'Hardware attestation failed: untrusted or self-signed CPU (no valid CA signature)';
    } else if (!mrenclaveMatch) {
      reason = 'MRENCLAVE mismatch: enclave binary is not approved';
    } else if (!notRevoked) {
      reason = 'Enclave certificate has been revoked by Hardware Authority';
    } else if (!prevHashBound) {
      reason = 'previousBlockHash mismatch (replay or pre-computation attempt)';
    } else if (!elapsedTimeValid) {
      reason =
        cert.waitDurationMs < minWaitMs
          ? `Wait duration ${cert.waitDurationMs} ms is below minimum floor (${minWaitMs} ms)`
          : `Elapsed time ${cert.elapsedMs} ms < declared wait ${cert.waitDurationMs} ms`;
    } else if (!signatureValid) {
      reason = 'WaitCertificate ECDSA P-256 signature verification failed';
    }

    return {
      valid,
      reason,
      checks: {
        hardwareAttestation,
        mrenclaveMatch,
        notRevoked,
        prevHashBound,
        elapsedTimeValid,
        signatureValid
      }
    };
  }

  // ---------------------------------------------------------------------------
  // Block Hash Helper
  // ---------------------------------------------------------------------------

  async function calculateBlockHash(block) {
    const payload = canonicalJSON({
      previousHash: block.previousHash,
      timestamp: block.timestamp,
      transactions: block.transactions,
      validator: block.validator || 'GENESIS',
      waitDurationMs: block.waitDurationMs || 0,
      waitCertificateSignature: block.waitCertificate ? block.waitCertificate.signature : ''
    });
    return sha256Hex(payload);
  }

  // ---------------------------------------------------------------------------
  // PoETEngine (Blockchain + Consensus + Security Labs + Telemetry)
  // ---------------------------------------------------------------------------

  class PoETEngine {
    constructor(options = {}) {
      this.targetBlockTimeMs = options.targetBlockTimeMs || 5000;
      this.minWaitMs = options.minWaitMs || 500;
      this.maxWaitMs = options.maxWaitMs || 60000;
      this.zTestMax = options.zTestMax !== undefined ? options.zTestMax : 3.0;
      this.zTestMinBlocks = options.zTestMinBlocks !== undefined ? options.zTestMinBlocks : 10;
      this.cTestCooldownBlocks = options.cTestCooldownBlocks || 0;
      this.miningReward = options.miningReward || 100;

      this.authority = null;
      this.nodes = [];
      this.chain = [];
      this.pristineChainSnapshot = null;
      this.pendingTransactions = [];
      this.securityLog = [];
      this.roundNumber = 0;
      this.isTampered = false;
      this.lastTamperedBlock = null;
    }

    logEvent(level, category, message) {
      const entry = {
        id: this.securityLog.length + 1,
        timestamp: new Date().toISOString(),
        level, // 'INFO' | 'VERIFIED' | 'BLOCKED' | 'ALERT'
        category,
        message
      };
      this.securityLog.unshift(entry);
      if (this.securityLog.length > 120) {
        this.securityLog.pop();
      }
      return entry;
    }

    async init() {
      this.authority = await HardwareAuthority.create();
      this.nodes = [];
      this.chain = [];
      this.pristineChainSnapshot = null;
      this.pendingTransactions = [];
      this.securityLog = [];
      this.roundNumber = 0;
      this.isTampered = false;
      this.lastTamperedBlock = null;

      // Genesis block
      const genesis = {
        block: 0,
        timestamp: '2010-01-01T00:00:00.000Z',
        transactions: [
          {
            fromAddress: null,
            toAddress: 'genesis-treasury',
            amount: 0,
            memo: 'Genesis Block'
          }
        ],
        previousHash: '0'.repeat(64),
        validator: 'GENESIS',
        hardwareModel: 'Root Anchor',
        shortCode: 'GEN',
        mrenclave: APPROVED_MRENCLAVE,
        waitDurationMs: 0,
        elapsedMs: 0,
        localMeanWaitTimeMs: this.targetBlockTimeMs,
        waitCertificate: null,
        isGenesis: true
      };
      genesis.hash = await calculateBlockHash(genesis);
      this.chain.push(genesis);

      // Default balanced verified TEE cluster
      await this.addNode('node-sgx-1', { hardwareModel: 'Intel SGX v2', silent: true });
      await this.addNode('node-tdx-2', { hardwareModel: 'Intel TDX', silent: true });
      await this.addNode('node-sev-3', { hardwareModel: 'AMD SEV-SNP', silent: true });

      // Seed a realistic opening transaction for the mempool
      this.pendingTransactions = [
        {
          fromAddress: 'account-alice',
          toAddress: 'account-bob',
          amount: 25,
          timestamp: Date.now(),
          memo: 'Initial seminar transfer'
        }
      ];

      this.logEvent(
        'VERIFIED',
        'CA_BOOT',
        HAS_SUBTLE
          ? 'Initialized IAS Root CA and 3 attested TEE nodes using Web Crypto ECDSA P-256.'
          : 'Initialized IAS Root CA and 3 attested TEE nodes in fallback hash mode (insecure HTTP origin).'
      );
    }

    async addNode(nodeAddress, options = {}) {
      const cleanAddr = String(nodeAddress || '').trim();
      if (!cleanAddr) throw new Error('Node address is required');
      if (this.nodes.some((n) => n.nodeAddress === cleanAddr)) {
        throw new Error(`Node "${cleanAddr}" already exists`);
      }
      const enclave = await TEEEnclave.create(cleanAddr, this.authority, options);
      this.nodes.push(enclave);
      if (!options.silent) {
        this.logEvent(
          enclave.verified ? (enclave.compromised ? 'ALERT' : 'VERIFIED') : 'BLOCKED',
          'NODE_JOIN',
          enclave.verified
            ? enclave.compromised
              ? `Added ${cleanAddr} (${enclave.hardwareModel}) — attested by CA, RNG bias ${enclave.timerBiasFactor}x active.`
              : `Registered ${cleanAddr} (${enclave.hardwareModel}) with CA-signed attestation ${enclave.attestationCertificate.certId}.`
            : `Registered ${cleanAddr} (${enclave.hardwareModel}) — UNVERIFIED self-signed hardware (will fail PoET attestation gate).`
        );
      }
      return enclave;
    }

    getNode(nodeAddress) {
      return this.nodes.find((n) => n.nodeAddress === nodeAddress) || null;
    }

    removeNode(nodeAddress) {
      const idx = this.nodes.findIndex((n) => n.nodeAddress === nodeAddress);
      if (idx === -1) return false;
      this.nodes.splice(idx, 1);
      this.logEvent('INFO', 'NODE_REMOVE', `Removed node ${nodeAddress} from network view.`);
      return true;
    }

    toggleNodeActive(nodeAddress) {
      const node = this.getNode(nodeAddress);
      if (!node) return null;
      node.active = !node.active;
      this.logEvent(
        'INFO',
        'NODE_STATE',
        `Node ${nodeAddress} ${node.active ? 'resumed' : 'paused'} participation.`
      );
      return node;
    }

    revokeNode(nodeAddress, reason = 'Operator revoked enclave certificate') {
      const node = this.getNode(nodeAddress);
      if (!node) return null;
      this.authority.revokeEnclave(node.enclaveId, reason);
      this.logEvent('ALERT', 'CA_REVOKE', `Revoked enclave ${node.enclaveId} (${nodeAddress}): ${reason}.`);
      return node;
    }

    restoreNode(nodeAddress) {
      const node = this.getNode(nodeAddress);
      if (!node) return null;
      this.authority.unrevokeEnclave(node.enclaveId);
      node.quarantined = false;
      node.quarantineReason = null;
      this.logEvent('VERIFIED', 'CA_RESTORE', `Restored enclave ${node.enclaveId} (${nodeAddress}) to active verified set.`);
      return node;
    }

    getActiveVerifiedNodes() {
      return this.nodes.filter(
        (n) =>
          n.active &&
          !n.quarantined &&
          n.verified &&
          !this.authority.isRevoked(n.enclaveId)
      );
    }

    getParticipatingNodes() {
      return this.nodes.filter((n) => n.active && !n.quarantined);
    }

    getQuarantinedNodes() {
      return this.nodes.filter((n) => n.quarantined);
    }

    getLocalMeanWaitTime() {
      const verifiedCount = this.getActiveVerifiedNodes().length;
      if (verifiedCount === 0) return this.targetBlockTimeMs;
      return this.targetBlockTimeMs * verifiedCount;
    }

    setTargetBlockTimeMs(ms) {
      this.targetBlockTimeMs = Math.max(2000, Math.min(15000, Math.round(ms)));
    }

    evaluateZTest(node) {
      if (!node) {
        return { zScore: 0, wins: 0, expectedWins: 0, totalRounds: 0, flagged: false, quarantined: false };
      }
      const sd = Math.sqrt(Math.max(0, node.varianceSum));
      const zScore = sd > 1e-9 ? (node.wins - node.expectedWins) / sd : 0;
      const flagged = node.roundsParticipated >= this.zTestMinBlocks && zScore > this.zTestMax;
      return {
        zScore,
        wins: node.wins,
        expectedWins: node.expectedWins,
        totalRounds: node.roundsParticipated,
        flagged,
        quarantined: node.quarantined
      };
    }

    evaluateCTest(node, nextHeight) {
      if (!this.cTestCooldownBlocks || node.lastWonHeight < 0) {
        return { passed: true, blocksSinceLastWin: null };
      }
      const diff = nextHeight - node.lastWonHeight;
      return {
        passed: diff > this.cTestCooldownBlocks,
        blocksSinceLastWin: diff
      };
    }

    createTransaction(fromAddress, toAddress, amount, memo = '') {
      const from = String(fromAddress || '').trim();
      const to = String(toAddress || '').trim();
      const amt = Number(amount);
      if (!from || !to) throw new Error('Sender and recipient addresses are required');
      if (!Number.isFinite(amt) || amt <= 0) throw new Error('Amount must be greater than 0');
      const tx = { fromAddress: from, toAddress: to, amount: amt, timestamp: Date.now() };
      if (memo) tx.memo = memo;
      this.pendingTransactions.push(tx);
      this.logEvent('INFO', 'TX_QUEUED', `Queued transaction: ${from} → ${to} (${amt} units).`);
      return tx;
    }

    getBalances() {
      const balances = new Map();
      // Include accounts and active nodes so tables are meaningful even early
      for (const n of this.nodes) {
        balances.set(n.nodeAddress, 0);
      }
      for (const block of this.chain) {
        if (!Array.isArray(block.transactions)) continue;
        for (const tx of block.transactions) {
          if (tx.fromAddress) {
            balances.set(tx.fromAddress, (balances.get(tx.fromAddress) || 0) - Number(tx.amount || 0));
          }
          if (tx.toAddress && tx.toAddress !== 'genesis-treasury') {
            balances.set(tx.toAddress, (balances.get(tx.toAddress) || 0) + Number(tx.amount || 0));
          }
        }
      }
      return Array.from(balances.entries())
        .map(([address, balance]) => ({ address, balance }))
        .sort((a, b) => b.balance - a.balance || a.address.localeCompare(b.address));
    }

    /**
     * Prepare a consensus round: draws wait timers from all participating nodes,
     * validates WaitCertificates in shortest-wait order, records rejected bids,
     * and returns the winning plan (without mutating the chain yet so UI can
     * animate the live timer race!).
     */
    async prepareConsensusRound(options = {}) {
      if (this.isTampered) {
        throw new Error('Chain is currently tampered. Restore the valid chain before mining new blocks.');
      }

      const participants = this.getParticipatingNodes();
      const verifiedParticipants = this.getActiveVerifiedNodes();
      if (verifiedParticipants.length === 0) {
        throw new Error('No active verified TEE nodes available to achieve consensus.');
      }

      const latestBlock = this.chain[this.chain.length - 1];
      const expectedPrevHash = latestBlock.hash;
      const localMeanWaitTimeMs = this.getLocalMeanWaitTime();
      const blockTransactions = this.pendingTransactions.map((tx) => Object.assign({}, tx));
      const blockDataHash = await sha256Hex({
        previousHash: expectedPrevHash,
        transactions: blockTransactions,
        height: this.chain.length
      });

      const bids = [];
      for (const node of participants) {
        const timerOpts = {
          minWaitMs: this.minWaitMs,
          maxWaitMs: this.maxWaitMs
        };
        if (options.rogueAddress === node.nodeAddress && typeof options.rogueWaitMs === 'number') {
          timerOpts.forgedWaitMs = options.rogueWaitMs;
        } else if (!node.verified && options.autoForgeUnverified !== false) {
          // Unverified rogue nodes attempt a 50ms forged wait claim to try stealing blocks
          timerOpts.forgedWaitMs = 50;
        }

        const timer = await node.createWaitTimer(expectedPrevHash, localMeanWaitTimeMs, timerOpts);
        const cert = await node.createWaitCertificate(timer, blockDataHash, timer.waitDurationMs);
        bids.push({
          node,
          timer,
          cert,
          waitDurationMs: timer.waitDurationMs,
          forged: Boolean(timer.forged),
          status: 'PENDING',
          validation: null
        });
      }

      // Sort by shortest claimed wait time first
      bids.sort((a, b) => a.waitDurationMs - b.waitDurationMs);

      const rejectedBids = [];
      let winnerBid = null;

      for (const bid of bids) {
        const check = await verifyWaitCertificate(bid.cert, expectedPrevHash, this.authority, {
          minWaitMs: this.minWaitMs,
          maxWaitMs: this.maxWaitMs
        });
        bid.validation = check;

        if (!check.valid) {
          bid.status = 'REJECTED';
          rejectedBids.push({
            nodeAddress: bid.node.nodeAddress,
            hardwareModel: bid.node.hardwareModel,
            waitDurationMs: bid.waitDurationMs,
            reason: check.reason,
            checks: check.checks
          });
          continue;
        }

        const cTest = this.evaluateCTest(bid.node, this.chain.length);
        if (!cTest.passed) {
          bid.status = 'REJECTED';
          rejectedBids.push({
            nodeAddress: bid.node.nodeAddress,
            hardwareModel: bid.node.hardwareModel,
            waitDurationMs: bid.waitDurationMs,
            reason: `c-test cooldown active (won ${cTest.blocksSinceLastWin} block(s) ago)`
          });
          continue;
        }

        if (!winnerBid) {
          bid.status = 'WINNER';
          winnerBid = bid;
        } else {
          bid.status = 'STANDBY';
        }
      }

      return {
        expectedPrevHash,
        blockDataHash,
        blockTransactions,
        localMeanWaitTimeMs,
        verifiedParticipantIds: verifiedParticipants.map((n) => n.nodeAddress),
        bids,
        rejectedBids,
        winnerBid,
        effectiveBlockTimeMs: winnerBid ? winnerBid.waitDurationMs : null
      };
    }

    async commitConsensusRound(roundPlan) {
      if (!roundPlan || !roundPlan.winnerBid) {
        throw new Error('No valid verified TEE winner found for this consensus round.');
      }

      this.roundNumber += 1;
      const verifiedSet = new Set(roundPlan.verifiedParticipantIds);
      const K = Math.max(1, verifiedSet.size);
      const p = 1 / K;

      // Update per-node statistical tracking (exact Poisson-binomial z-test)
      for (const bid of roundPlan.bids) {
        bid.node.lastWaitMs = bid.waitDurationMs;
        if (verifiedSet.has(bid.node.nodeAddress)) {
          bid.node.roundsParticipated += 1;
          bid.node.expectedWins += p;
          bid.node.varianceSum += p * (1 - p);
        }
      }

      const winner = roundPlan.winnerBid.node;
      const cert = roundPlan.winnerBid.cert;
      winner.wins += 1;
      winner.lastWonHeight = this.chain.length;

      // Build and append the new block
      const newBlock = {
        block: this.chain.length,
        timestamp: new Date().toISOString(),
        transactions: roundPlan.blockTransactions,
        previousHash: roundPlan.expectedPrevHash,
        validator: winner.nodeAddress,
        hardwareModel: winner.hardwareModel,
        shortCode: winner.shortCode,
        mrenclave: cert.mrenclave,
        waitDurationMs: cert.waitDurationMs,
        elapsedMs: cert.elapsedMs,
        localMeanWaitTimeMs: roundPlan.localMeanWaitTimeMs,
        waitCertificate: cert,
        isGenesis: false
      };
      newBlock.hash = await calculateBlockHash(newBlock);
      this.chain.push(newBlock);

      // Reset mempool with block reward for the winning validator
      this.pendingTransactions = [
        {
          fromAddress: null,
          toAddress: winner.nodeAddress,
          amount: this.miningReward,
          timestamp: Date.now(),
          memo: `Block #${newBlock.block} PoET reward`
        }
      ];

      // Log rejected bids explicitly
      for (const rej of roundPlan.rejectedBids) {
        this.logEvent(
          'BLOCKED',
          'BID_REJECTED',
          `Rejected ${rej.nodeAddress} (${rej.waitDurationMs} ms claim): ${rej.reason}.`
        );
      }

      this.logEvent(
        'VERIFIED',
        'BLOCK_MINED',
        `Block #${newBlock.block} forged by ${winner.nodeAddress} (${winner.hardwareModel}) after ${(cert.waitDurationMs / 1000).toFixed(2)}s wait.`
      );

      // Evaluate Sawtooth z-test across all active verified nodes
      const newlyQuarantined = [];
      for (const node of this.nodes) {
        if (verifiedSet.has(node.nodeAddress) && !node.quarantined) {
          const z = this.evaluateZTest(node);
          node.lastZScore = z.zScore;
          if (z.flagged && K >= 2) {
            node.quarantined = true;
            node.quarantineReason = `Sawtooth z-test exceeded threshold (z = ${z.zScore.toFixed(2)} > ${this.zTestMax.toFixed(1)} after ${z.totalRounds} rounds; ${z.wins} wins vs ${z.expectedWins.toFixed(1)} expected)`;
            newlyQuarantined.push({ node, z });
            this.logEvent(
              'ALERT',
              'ZTEST_QUARANTINE',
              `QUARANTINED ${node.nodeAddress}! ${node.quarantineReason}.`
            );
          }
        }
      }

      // Snapshot pristine state whenever chain is valid
      if (!this.isTampered) {
        this.pristineChainSnapshot = JSON.parse(JSON.stringify(this.chain));
      }

      return {
        block: newBlock,
        winner,
        cert,
        rejectedBids: roundPlan.rejectedBids,
        newlyQuarantined
      };
    }

    async runConsensusRound(options = {}) {
      const plan = await this.prepareConsensusRound(options);
      const committed = await this.commitConsensusRound(plan);
      return Object.assign({}, plan, committed);
    }

    /**
     * Tamper a mined block's transaction data (leaving hash & cert untouched)
     * to demonstrate immediate cryptographic detection across the chain.
     */
    tamperBlock(blockIndex, newAmount = 999999) {
      const idx = Number(blockIndex);
      if (!Number.isInteger(idx) || idx < 1 || idx >= this.chain.length) {
        throw new Error('Choose a mined block (#1 or higher) to tamper.');
      }
      if (!this.isTampered) {
        this.pristineChainSnapshot = JSON.parse(JSON.stringify(this.chain));
      }
      const target = this.chain[idx];
      if (!Array.isArray(target.transactions) || target.transactions.length === 0) {
        target.transactions = [
          {
            fromAddress: 'account-alice',
            toAddress: 'attacker-wallet',
            amount: newAmount,
            timestamp: Date.now(),
            memo: 'TAMPERED PAYLOAD'
          }
        ];
      } else {
        target.transactions[0] = Object.assign({}, target.transactions[0], {
          toAddress: 'attacker-wallet',
          amount: newAmount,
          memo: 'TAMPERED PAYLOAD'
        });
      }
      this.isTampered = true;
      this.lastTamperedBlock = idx;
      this.logEvent(
        'ALERT',
        'CHAIN_TAMPER',
        `Tampered Block #${idx} transaction payload (set amount = ${newAmount}, recipient = attacker-wallet). Running integrity check.`
      );
      return target;
    }

    restoreValidChain() {
      if (!this.pristineChainSnapshot) return false;
      this.chain = JSON.parse(JSON.stringify(this.pristineChainSnapshot));
      this.isTampered = false;
      this.lastTamperedBlock = null;
      this.logEvent('VERIFIED', 'CHAIN_RESTORE', 'Restored pristine verified blockchain state.');
      return true;
    }

    async validationCheck() {
      const results = [];
      let allValid = true;

      for (let i = 0; i < this.chain.length; i++) {
        const block = this.chain[i];
        const expectedHash = await calculateBlockHash(block);
        const hashValid = block.hash === expectedHash;

        if (i === 0) {
          results.push({
            block: block.block,
            valid: hashValid,
            reasons: hashValid ? [] : ['Genesis block hash mismatch'],
            checks: {
              hashValid,
              prevHashValid: true,
              validatorMatch: true,
              hardwareAttestation: true,
              mrenclaveMatch: true,
              notRevoked: true,
              prevHashBound: true,
              elapsedTimeValid: true,
              signatureValid: true
            }
          });
          if (!hashValid) allValid = false;
          continue;
        }

        const prevBlock = this.chain[i - 1];
        const prevHashValid = block.previousHash === prevBlock.hash;
        const certResult = await verifyWaitCertificate(
          block.waitCertificate,
          prevBlock.hash,
          this.authority,
          { minWaitMs: this.minWaitMs, maxWaitMs: this.maxWaitMs }
        );
        const validatorMatch =
          Boolean(block.waitCertificate) &&
          block.validator === block.waitCertificate.validatorAddress;

        const reasons = [];
        if (!hashValid) reasons.push('Block SHA-256 hash mismatch (payload modified after sealing)');
        if (!prevHashValid) reasons.push('previousHash link broken');
        if (!validatorMatch) reasons.push('Block validator does not match WaitCertificate owner');
        if (!certResult.valid) reasons.push(certResult.reason);

        const valid = hashValid && prevHashValid && validatorMatch && certResult.valid;
        if (!valid) allValid = false;

        results.push({
          block: block.block,
          valid,
          reasons,
          checks: {
            hashValid,
            prevHashValid,
            validatorMatch,
            hardwareAttestation: certResult.checks.hardwareAttestation,
            mrenclaveMatch: certResult.checks.mrenclaveMatch,
            notRevoked: certResult.checks.notRevoked,
            prevHashBound: certResult.checks.prevHashBound,
            elapsedTimeValid: certResult.checks.elapsedTimeValid,
            signatureValid: certResult.checks.signatureValid
          }
        });
      }

      return { valid: allValid, results };
    }

    /**
     * Monte Carlo simulation of Attack 4: Majority Verified Hardware Takeover (Sybil).
     * Even with genuine attested TEEs, an attacker owning fraction f of all verified
     * enclaves wins approximately fraction f of blocks (linear, like PoW hashpower).
     */
    simulateHardwareTakeover(attackerSharePct = 35, rounds = 100) {
      const share = Math.max(5, Math.min(90, Number(attackerSharePct) || 35)) / 100;
      // Pick clean integer enclave counts totaling 20 verified TEEs (so 5% increments are exact)
      const totalNodes = 20;
      const attackerNodes = Math.max(1, Math.round(totalNodes * share));
      const honestNodes = totalNodes - attackerNodes;
      const expectedWinPct = (attackerNodes / totalNodes) * 100;
      const localMean = this.targetBlockTimeMs * totalNodes;

      let attackerWins = 0;
      let honestWins = 0;
      const history = [];

      for (let r = 1; r <= rounds; r++) {
        let minWait = Infinity;
        let winnerIsAttacker = false;
        for (let i = 0; i < totalNodes; i++) {
          const u = Math.min(0.999999, Math.max(0.000001, Math.random()));
          const w = -localMean * Math.log(1 - u);
          if (w < minWait) {
            minWait = w;
            winnerIsAttacker = i < attackerNodes;
          }
        }
        if (winnerIsAttacker) attackerWins += 1;
        else honestWins += 1;
        history.push({
          round: r,
          winner: winnerIsAttacker ? 'attacker' : 'honest',
          attackerPctSoFar: (attackerWins / r) * 100
        });
      }

      const attackerWinPct = (attackerWins / rounds) * 100;
      return {
        attackerSharePct: Number(attackerSharePct),
        expectedWinPct,
        attackerNodes,
        honestNodes,
        rounds,
        attackerWins,
        honestWins,
        attackerWinPct,
        honestWinPct: (honestWins / rounds) * 100,
        majorityControlled: attackerWinPct > 50,
        history
      };
    }

    getObservedAvgBlockTimeMs() {
      const mined = this.chain.slice(1);
      if (mined.length === 0) return null;
      const sum = mined.reduce((acc, b) => acc + (b.waitDurationMs || 0), 0);
      return sum / mined.length;
    }
  }

  global.PoETLab = {
    APPROVED_MRENCLAVE,
    ROGUE_MRENCLAVE,
    HARDWARE_PROFILES,
    isSecureCrypto: HAS_SUBTLE,
    cryptoModeLabel: HAS_SUBTLE ? 'Web Crypto ECDSA P-256' : 'Fallback SHA-256 Shim',
    canonicalJSON,
    sha256Hex,
    HardwareAuthority,
    TEEEnclave,
    verifyWaitCertificate,
    calculateBlockHash,
    PoETEngine
  };
})(window);
