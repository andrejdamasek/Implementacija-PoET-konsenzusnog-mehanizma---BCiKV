const Block = require('./Block.js');
const Transaction = require('./Transaction.js');

const ProofOfWork = require('../consensus/proof-of-work.js');
const ProofOfStake = require('../consensus/proof-of-stake.js');
const ProofOfAuthority = require('../consensus/proof-of-authority.js');
const ProofOfElapsedTime = require('../consensus/proof-of-elapsed-time.js');

class Blockchain {
    constructor (consensus, consensusInstance = null) {
        this.consensus = consensus;
        this.consensusInstance = consensusInstance;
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
            // In PoET, minerAddress is the winner proof object: { validator, waitTime, waitCertificate }
            if (
                !this.consensusInstance ||
                !minerAddress ||
                !this.consensusInstance.verifyWaitCertificate(
                    minerAddress.waitCertificate,
                    this.getLatestBlock().hash,
                    minerAddress.validator,
                    minerAddress.waitTime
                )
            ) {
                console.log("Block rejected: Invalid PoET wait certificate or unverified hardware!");
                return false;
            }

            block.validator = minerAddress.validator;
            block.waitTime = minerAddress.waitTime;
            block.waitCertificate = minerAddress.waitCertificate;

            let algorithm = new ProofOfElapsedTime(block);
            block = algorithm.generateBlock();
            block.block = this.chain.length;
            this.chain.push(block);
            this.pendingTransactions = [
                new Transaction(null, block.validator, this.miningReward)
            ];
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
                case 'poet':
                    consensusAlgorithm = new ProofOfElapsedTime(copiedBlock);
                    if (
                        !this.consensusInstance ||
                        !this.consensusInstance.verifyWaitCertificate(
                            currentBlock.waitCertificate,
                            previousBlock.hash,
                            currentBlock.validator,
                            currentBlock.waitTime
                        )
                    ) {
                        console.log("Block " + currentBlock.block + " has an invalid PoET certificate or unverified hardware!");
                        validChain = false;
                    }
                    break;    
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
    }

}

module.exports = Blockchain;