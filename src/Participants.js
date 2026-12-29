class Participants {
    static nodes() {
        return [
            ["node-address-1", 0],
            ["node-address-2", 0],
            ["node-address-3", 0]
        ];
    };

    static accounts() {
        return [
            ["account-address-1", 0],
            ["account-address-2", 0]
        ];
    };

    static hardwareNodes() {
        return [
            {
                address: "node-address-1",
                hardwareModel: "Intel SGX v2",
                verified: true
            },
            {
                address: "node-address-2",
                hardwareModel: "Intel TDX",
                verified: true
            },
            {
                address: "node-address-3",
                hardwareModel: "AMD SEV-SNP",
                verified: true
            },
            {
                address: "rogue-node-4",
                hardwareModel: "Unverified Commodity CPU",
                verified: false
            }
        ];
    };
}

module.exports = Participants;