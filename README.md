# BlockchainJS — PoET Consensus & Verified Hardware Lab

This project extends the educational **BlockchainJS** repository (PoW, PoS, PoA) with a complete, cryptographically verified **Proof of Elapsed Time (PoET)** consensus implementation modeled on **Hyperledger Sawtooth** and trusted hardware (**TEE** — Intel SGX v2, Intel TDX, AMD SEV-SNP).

> **Live Interactive Demo (GitHub Pages):**  
> [https://andrejdamasek.github.io/Implementacija-PoET-konsenzusnog-mehanizma---BCiKV/](https://andrejdamasek.github.io/Implementacija-PoET-konsenzusnog-mehanizma---BCiKV/)

## Repository Structure

| Path | Description |
| --- | --- |
| `src/Block.js` | Block structure and genesis block hash helper |
| `src/Transaction.js` | Transaction data model (`fromAddress`, `toAddress`, `amount`) |
| `src/Participants.js` | Default nodes, accounts, and `hardwareNodes()` TEE profiles |
| `src/Blockchain.js` | Multi-consensus blockchain (`pow`, `pos`, `poa`, `poet`) with validation & balances |
| `src/VerifiedHardware.js` | Simulated Root CA (`HardwareAuthority`), `TEEEnclave`, ECDSA P-256 attestation & `verifyWaitCertificate` |
| `consensus/proof-of-work.js` | Proof of Work (hash puzzle difficulty) |
| `consensus/proof-of-stake.js` | Proof of Stake (stake-weighted validator selection) |
| `consensus/proof-of-authority.js` | Proof of Authority (authorized validator list) |
| `consensus/proof-of-elapsed-time.js` | PoET consensus engine (Sawtooth local mean, `WaitCertificate`, `z-test`, `c-test`) |
| `example-pow.js` | PoW CLI demo |
| `example-pos.js` | PoS CLI demo |
| `example-poa.js` | PoA CLI demo |
| `example-poet.js` | PoET CLI demo with scaled real timers, 3 verified TEEs, 1 rogue node & forged-block test |
| `simulate-attacks.js` | 5-scenario network, energy, tampering, biased-TEE `z-test`, and Sybil majority sweep suite |
| `test/poet.test.js` | Built-in `node:test` unit, integration, and CLI regression tests |
| `docs/` | Zero-build static interactive web app for GitHub Pages (Web Crypto API ECDSA P-256) |

## What is a Blockchain?

A blockchain is a growing list of records, called blocks, that are linked using cryptography. Each block contains a cryptographic hash of the previous block, a timestamp, and transaction data ([Wikipedia](https://en.wikipedia.org/wiki/Blockchain)).

```json
[
    {
        "block": 0,
        "previousHash": "0",
        "timestamp": "01/01/2010",
        "transactions": "GenesisBlock",
        "hash": "c089b45f1bd2411f615e2d75eb6578488385199477c18c4022f8273ca557abfe",
        "nonce": 0
    }
]
```

Once recorded, data in any block cannot be altered retroactively without invalidating its cryptographic hash and every subsequent block linked via `previousHash`.

## What is Consensus and Why is it Important?

In a distributed ledger there is no central database administrator guaranteeing validity across peers. Because any participant can submit blocks (including malformed or adversarial ones; see [Byzantine fault](https://en.wikipedia.org/wiki/Byzantine_fault)), nodes rely on a consensus algorithm to agree on who produces the next block and how it is verified.

---

## Proof of Elapsed Time (PoET) & Verified Hardware

**Proof of Elapsed Time (PoET)** replaces Proof of Work's energy-intensive hash puzzle with a **provable random sleep timer** executed inside a **Trusted Execution Environment (TEE)** such as **Intel SGX**, **Intel TDX**, or **AMD SEV-SNP**.

### Why Verified Hardware (TEE) is Mandatory

Without hardware attestation, any software-only node could simply ignore its random wait timer, claim `waitDurationMs = 1`, and win every single block. PoET solves this by requiring every validator to run an approved enclave binary (`MRENCLAVE`) inside tamper-resistant hardware certified by a trusted Root CA (simulated here by `HardwareAuthority`, modeled after the Intel Attestation Service):

1. **Remote Attestation:** On registration, the Root CA signs the enclave's identity, `hardwareModel`, `MRENCLAVE` digest, and enclave ECDSA P-256 public key.
2. **Wait Timer Binding:** The enclave samples a private random wait time bound cryptographically to `previousBlockHash` so timers cannot be pre-computed or replayed across heights.
3. **Wait Certificate:** Only after the timer elapses does the honest enclave sign a `WaitCertificate` committing to `previousBlockHash`, `blockDataHash`, `waitDurationMs`, and `elapsedMs`.
4. **Public Verification:** Every peer validates the certificate via `verifyWaitCertificate(...)` against the trusted Root CA public key, approved `MRENCLAVE`, revocation list, `previousHash` binding, minimum wait bounds, and ECDSA P-256 signature.

### Block Formation Frequency & Leader Election

PoET uses the **Hyperledger Sawtooth** exponential wait-time formula to keep the network's average block interval constant regardless of how many verified nodes participate:

- Each active verified TEE samples its wait duration independently from an exponential distribution:
  $$W_i = -\mu_{\text{local}} \cdot \ln(1 - U_i), \quad U_i \sim \text{Uniform}(0, 1)$$
- The local mean scales linearly with the number of active, non-quarantined, non-revoked verified enclaves $N_{\text{verified}}$:
  $$\mu_{\text{local}} = N_{\text{verified}} \cdot T_{\text{target}}$$
- Because the minimum of $N$ i.i.d. exponential random variables with mean $\mu_{\text{local}}$ is itself exponential with mean $\mu_{\text{local}} / N$, the expected network block time equals the target interval:
  $$E\bigl[\min(W_1, \dots, W_{N})\bigr] = T_{\text{target}}$$
- **Leader Election:** The first verified enclave whose timer expires broadcasts its block and signed `WaitCertificate`. All other nodes verify the certificate (plus optional `z-test` and `c-test` checks) before appending the block and crediting the mining reward (`100`).

### Security & Attack Simulations (`simulate-attacks.js`)

| # | Scenario | What It Demonstrates | Primary Defense |
| --- | --- | --- | --- |
| 1 | Normal Verified TEE Network | 20 blocks across Intel SGX v2, Intel TDX, and AMD SEV-SNP; observed avg block time vs `T_target`, win fairness & `z-scores`, PoET vs PoW energy comparison | Sawtooth exponential scaling (`N × T_target`) |
| 2 | Unverified Fake-Timer Attack & Revocation | Rogue commodity CPU forging `10 ms` wait times (100% blocked) + Root CA revoking a previously valid enclave and recalculating `localMeanWaitTime` | Hardware Attestation Gate, `MRENCLAVE` whitelist, CRL revocation |
| 3 | Post-hoc Block & Certificate Tampering | Mutating a transaction amount, `WaitCertificate.waitDurationMs`, and ECDSA signature in mined blocks | Block SHA-256 hash chain, `previousHash` binding, ECDSA P-256 signature verification |
| 4 | Compromised Attested TEE (Biased Timer) | Genuine CA-attested SGX node with rigged RNG (`timerBiasFactor = 0.05`); tracks exact round where `z > 3.0` triggers auto-quarantine and subsequent CA revocation | Statistical Sawtooth `z-test` & automated quarantine (+ `c-test` cooldown option) |
| 5 | Majority Verified Hardware Takeover (Sybil Sweep) | Attacker owning 10%, 33%, 51%, and 75% of legitimate verified TEEs (100 rounds each, `z-test` disabled) | Honest caveat: PoET gives 1 vote per genuine enclave, so >50% real hardware yields majority control |

---

## How to Run

```shell
# Install dependencies (only crypto-js; PoET crypto uses built-in Node.js crypto)
npm install

# Run the PoET consensus demo (4 rounds, scaled real timers, forged-block test)
npm run poet

# Run all 5 network & security simulations
npm run simulate

# Run the unit, integration, and CLI regression test suite (node:test)
npm test

# Run the original BlockchainJS consensus examples
npm run pow
npm run pos
npm run poa
```

Equivalent direct commands: `node example-poet.js`, `node simulate-attacks.js`, `node --test test/poet.test.js`, `node example-pow.js`, `node example-pos.js`, `node example-poa.js`.

---

## Live Interactive GitHub Pages Demo (`/docs`)

The `docs/` directory contains a zero-build, pure static interactive PoET lab (HTML + CSS + ES6 JS using the browser **Web Crypto API** `crypto.subtle` for ECDSA P-256 keys and signatures):

- **Live URL:** [https://andrejdamasek.github.io/Implementacija-PoET-konsenzusnog-mehanizma---BCiKV/](https://andrejdamasek.github.io/Implementacija-PoET-konsenzusnog-mehanizma---BCiKV/)
- **Features:** Live wait-timer race bars, custom TEE node creation & revocation, mempool & balances, interactive Attack Lab (rogue hardware, block tampering, biased-TEE `z-test` quarantine, Sybil hardware-share simulator), clickable Blockchain Explorer with Attestation Inspector, and live inline SVG telemetry charts.

### Deploying to GitHub Pages

1. Open the repository **Settings → Pages** on GitHub.
2. Under **Build and deployment**, select **Deploy from a branch**.
3. Choose the default branch (e.g., `main`) and set the folder to **`/docs`**.
4. Save; GitHub Pages automatically serves `docs/index.html` with HTTPS (required for `crypto.subtle`).

For local preview, serve `docs/` over `http://localhost` (e.g., `npx serve docs` or `python3 -m http.server -d docs 8000`).