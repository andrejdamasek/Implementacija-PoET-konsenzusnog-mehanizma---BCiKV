const Blockchain = require('./src/Blockchain.js');
const Transaction = require('./src/Transaction.js');
const Participants = require('./src/Participants.js');
const ProofOfElapsedTime = require('./consensus/proof-of-elapsed-time.js');

const repeat_lines = 50;

(async () => {
    console.log("-".repeat(repeat_lines));
    console.log("New Blockchain started with Proof of Elapsed Time (PoET)");
    console.log("-".repeat(repeat_lines));

    // Wait times between 200ms and 1500ms for fast simulation
    let poet = new ProofOfElapsedTime(null, 200, 1500);
    let blockchain = new Blockchain('poet', poet);
    console.log("Genesis Block 1 created");
    console.log("-".repeat(repeat_lines));

    console.log("\nNodes joining the network & hardware attestation...");
    const nodes = Participants.nodes();
    poet.registerNode(nodes[0][0], true);  // Verified TEE hardware
    poet.registerNode(nodes[1][0], true);  // Verified TEE hardware
    poet.registerNode(nodes[2][0], true);  // Verified TEE hardware
    poet.registerNode("unverified-node-4", false); // Unverified hardware (must be rejected)

    console.log("-".repeat(repeat_lines));
    console.log('\nFirst Transactions created...\n');
    blockchain.createTransaction(new Transaction(Participants.accounts()[0][0], Participants.accounts()[1][0], 100));
    blockchain.createTransaction(new Transaction(Participants.accounts()[1][0], Participants.accounts()[0][0], 50));

    console.log("-".repeat(repeat_lines));
    console.log('Creating Block 2...');
    console.time("PoET Round 1 Time");
    let winner1 = await poet.selectWinner(blockchain.getLatestBlock().hash);
    console.log("Winner selected: " + winner1.validator + " (wait: " + winner1.waitTime + " ms)");
    blockchain.generateBlock(winner1);
    console.timeEnd("PoET Round 1 Time");

    console.log("-".repeat(repeat_lines));
    console.log('\nNew Transactions created...');
    blockchain.createTransaction(new Transaction(Participants.accounts()[1][0], Participants.accounts()[0][0], 130));

    console.log("-".repeat(repeat_lines));
    console.log('Creating Block 3...');
    console.log('Winner of Block 2 is being rewarded...');
    console.time("PoET Round 2 Time");
    let winner2 = await poet.selectWinner(blockchain.getLatestBlock().hash);
    console.log("Winner selected: " + winner2.validator + " (wait: " + winner2.waitTime + " ms)");
    blockchain.generateBlock(winner2);
    console.timeEnd("PoET Round 2 Time");

    /**
     * Security demonstration: unverified hardware trying to forge a block with waitTime = 1ms
     */
    console.log("\n" + "-".repeat(repeat_lines));
    console.log("Security test: Unverified node attempting to forge a block...");
    const forgedProof = {
        validator: "unverified-node-4",
        waitTime: 1,
        waitCertificate: {
            payload: {
                validator: "unverified-node-4",
                enclaveId: "FAKE-TEE",
                previousHash: blockchain.getLatestBlock().hash,
                waitTime: 1,
                timestamp: Date.now()
            },
            signature: "deadbeef"
        }
    };
    blockchain.generateBlock(forgedProof);

    /**
     * Validation check of the blockchain
     */
    console.log("\n" + "-".repeat(repeat_lines) + "\n" + "-".repeat(repeat_lines));
    console.log("Validation check...");
    blockchain.validationCheck();

    /**
     * Print balances
     */
    console.log("\n" + "-".repeat(repeat_lines));
    Participants.nodes().forEach(function(node) {
        console.log('Balance of ' + node[0] + ':\t' + blockchain.getBalanceOfAddress(node[0]));
    });
    Participants.accounts().forEach(function(account) {
        console.log('Balance of ' + account[0] + ':\t' + blockchain.getBalanceOfAddress(account[0]));
    });

    /**
     * Print blockchain
     */
    console.log("\n" + "-".repeat(repeat_lines) + "\n" + "-".repeat(repeat_lines));
    console.log("Blockchain");
    console.log(JSON.stringify(blockchain.chain, '', 4));
    console.log("-".repeat(repeat_lines));
    console.log("Pending transactions");
    console.log(JSON.stringify(blockchain.pendingTransactions, '', 4));
})();