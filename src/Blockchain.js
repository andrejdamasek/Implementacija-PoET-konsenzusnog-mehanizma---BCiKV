const Block = require('./Block.js');
const Transaction = require('./Transaction.js');

const ProofOfWork = require('../consensus/proof-of-work.js');
const ProofOfStake = require('../consensus/proof-of-stake.js');
const ProofOfAuthority = require('../consensus/proof-of-authority.js');
const ProofOfElapsedTime = require('../consensus/proof-of-elapsed-time.js');

const { verifyWaitCertificate } = require('./VerifiedHardware.js');

class Blockchain {
    constructor (consensus, consensusInstance = null) {
        this.consensus = consensus;
        if (consensus === 'poet') {
            if (consensusInstance instanceof ProofOfElapsedTime) {
                this.poetEngine = consensusInstance;
            } else if (consensusInstance && typeof consensusInstance === 'object') {
                this.poetEngine = new ProofOfElapsedTime(null, consensusInstance);
            } else {
                this.poetEngine = new ProofOfElapsedTime(null, {});
            }
            this.consensusInstance = this.poetEngine;
        } else {
            this.consensusInstance = consensusInstance;
        }
        this.chain = [this.createGenesisBlock()];
        this.pendingTransactions = [];
        this.participants = [];
        this.miningReward = 100;
    }

    createGenesisBlock() {
        return new Block("01/01/2010","GenesisBlock","0");
    }

    getLatestBlock() {
        return this.chain[this.chain.length - 1];
    }

    generateBlock(minerAddress, difficulty = 2) { 
        let block = new Block(Date.now(), this.pendingTransactions, this.getLatestBlock().hash);
        
        if (['pow','pos'].includes(this.consensus)){
            
            if (this.consensus == 'pow') {
                let algorithm = new ProofOfWork(block);
                block = algorithm.generateBlock(difficulty);
            } else if (this.consensus == 'pos') {
                let algorithm = new ProofOfStake(block);
                block.validator = minerAddress;
                block = algorithm.generateBlock();
            }

            block.block = this.chain.length;
            this.chain.push(block);
            this.pendingTransactions = [
                new Transaction(null, minerAddress, this.miningReward)
            ]
        } else if (this.consensus == 'poa'){ 
            let algorithm = new ProofOfAuthority(block);
            block.validator = minerAddress;
            block = algorithm.generateBlock();
            block.block = this.chain.length;
            this.chain.push(block);
            this.pendingTransactions = [];
        }
        else if (this.consensus == 'poet') {
            const waitCertificate = (difficulty && typeof difficulty === 'object' && difficulty.waitCertificate)
                ? difficulty.waitCertificate
                : difficulty;

            const verification = verifyWaitCertificate(
                waitCertificate,
                this.getLatestBlock().hash,
                this.poetEngine.hardwareAuthority,
                {
                    minWaitMs: this.poetEngine.minWaitMs,
                    maxWaitMs: this.poetEngine.maxWaitMs
                }
            );

            if (!verification.valid) {
                throw new Error(`PoET block rejected: ${verification.reason}`);
            }

            if (waitCertificate.validatorAddress !== minerAddress) {
                throw new Error(
                    `PoET block rejected: validator ${minerAddress} does not match certificate validatorAddress ${waitCertificate.validatorAddress}`
                );
            }

            block.validator = minerAddress;
            block.waitCertificate = waitCertificate;
            block.hardwareModel = (difficulty && typeof difficulty === 'object' && difficulty.hardwareModel)
                ? difficulty.hardwareModel
                : waitCertificate.hardwareModel;
            block.waitDurationMs = (difficulty && typeof difficulty === 'object' && difficulty.waitDurationMs !== undefined)
                ? difficulty.waitDurationMs
                : waitCertificate.waitDurationMs;

            let algorithm = new ProofOfElapsedTime(block, {
                hardwareAuthority: this.poetEngine.hardwareAuthority
            });
            block = algorithm.generateBlock(waitCertificate);
            block.block = this.chain.length;
            this.chain.push(block);
            this.pendingTransactions = [
                new Transaction(null, minerAddress, this.miningReward)
            ];
            return block;
        }
    }

    createTransaction(transaction) {
        this.pendingTransactions.push(transaction);
    }

    registerParticipant(account) {
        this.participants.push(account);
    }

    getBalanceOfAddress(address) {
        let balance = 0;

        for(const block of this.chain) {
            for(const trans of block.transactions) {
                if(trans.fromAddress === address) {
                    balance -= trans.amount;
                }
                if(trans.toAddress === address) {
                    balance += trans.amount;
                }
            }
        }

        return balance;
    }

    validationCheck() {
        let consensusAlgorithm = null;
        let validChain = true;
        for (let i = 1; i < this.chain.length; i++) {
            const currentBlock = this.chain[i];
            const previousBlock = this.chain[i - 1];

            const copiedBlock = Object.assign({}, currentBlock);
            
            switch (this.consensus) {
                default: case 'pow':
                    consensusAlgorithm = new ProofOfWork(copiedBlock);
                    break;
                case 'pos':
                    consensusAlgorithm = new ProofOfStake(copiedBlock);
                    break;
                case 'poa':
                    consensusAlgorithm = new ProofOfAuthority(copiedBlock);
                    break;
                case 'poet': {
                    consensusAlgorithm = new ProofOfElapsedTime(copiedBlock, {
                        hardwareAuthority: this.poetEngine.hardwareAuthority
                    });
                    const certCheck = verifyWaitCertificate(
                        currentBlock.waitCertificate,
                        previousBlock.hash,
                        this.poetEngine.hardwareAuthority,
                        {
                            minWaitMs: this.poetEngine.minWaitMs,
                            maxWaitMs: this.poetEngine.maxWaitMs
                        }
                    );
                    if (!certCheck.valid) {
                        console.log("Block " + currentBlock.block + " is invalid: " + certCheck.reason);
                        validChain = false;
                    } else if (currentBlock.validator !== currentBlock.waitCertificate.validatorAddress) {
                        console.log(
                            "Block " + currentBlock.block + " is invalid: validator " +
                            currentBlock.validator + " does not match certificate validatorAddress " +
                            currentBlock.waitCertificate.validatorAddress
                        );
                        validChain = false;
                    }
                    break;
                }
            } 

            if(currentBlock.hash !== consensusAlgorithm.calculateHash()) {
                console.log("Block "+ currentBlock.block + " is invalid!");
                validChain = false;
            }
            if (currentBlock.previousHash !== previousBlock.hash) {
                console.log("Block "+ currentBlock.block + " is invalid!");
                validChain = false;
            }
        }
        if(validChain){
            console.log("Blockchain is valid.");
        }
        return validChain;
    }

}

module.exports = Blockchain;