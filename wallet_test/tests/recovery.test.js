const assert = require("node:assert/strict");

const { mnemonicToSeedSync } = require("@scure/bip39");
const { HDKey } = require("@scure/bip32");
const { HDNodeWallet } = require("ethers");
const { TronWeb } = require("tronweb");

const phrase =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

function recoverWallets() {
    const seed = mnemonicToSeedSync(phrase);
    const root = HDKey.fromMasterSeed(seed);

    const result = {
        BSC: [],
        TRON: []
    };

    for (let index = 0; index < 3; index++) {
        const bscPath = `m/44'/60'/0'/0/${index}`;
        const tronPath = `m/44'/195'/0'/0/${index}`;

        const bscWallet = HDNodeWallet.fromPhrase(
            phrase, "", bscPath
        );

        const tronNode = root.derive(tronPath);

        const tronPrivateKey = Buffer
            .from(tronNode.privateKey)
            .toString("hex");

        const tronAddress =
            TronWeb.address.fromPrivateKey(tronPrivateKey);

        result.BSC.push(bscWallet.address);
        result.TRON.push(tronAddress);
    }

    return result;
}

let passed = 0;
let failed = 0;

function check(name, callback) {
    try {
        callback();
        passed++;
        console.log("PASS:", name);
    } catch (error) {
        failed++;
        console.log("FAIL:", name);
        console.log(error.message);
    }
}

check("Recovery produces identical BSC addresses", () => {
    const first = recoverWallets();
    const second = recoverWallets();

    assert.deepEqual(first.BSC, second.BSC);
});

check("Recovery produces identical TRON addresses", () => {
    const first = recoverWallets();
    const second = recoverWallets();

    assert.deepEqual(first.TRON, second.TRON);
});

check("BSC recovery produces three unique addresses", () => {
    const wallets = recoverWallets();

    assert.equal(
        new Set(wallets.BSC).size,
        3
    );
});

check("TRON recovery produces three unique addresses", () => {
    const wallets = recoverWallets();

    assert.equal(
        new Set(wallets.TRON).size,
        3
    );
});

check("Recovered addresses preserve account order", () => {
    const wallets = recoverWallets();

    assert.equal(
        wallets.BSC[0],
        "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
    );

    assert.equal(
        wallets.TRON[0],
        "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH"
    );
});

console.log("\n===== RECOVERY TEST SUMMARY =====");
console.log("Passed:", passed);
console.log("Failed:", failed);

if (failed > 0) process.exitCode = 1;
