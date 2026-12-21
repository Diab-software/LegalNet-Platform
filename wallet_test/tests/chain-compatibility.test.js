const assert = require("node:assert/strict");

const { mnemonicToSeedSync } = require("@scure/bip39");
const { HDKey } = require("@scure/bip32");
const { HDNodeWallet, computeAddress } = require("ethers");
const { TronWeb } = require("tronweb");

const mnemonic =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

const seed = mnemonicToSeedSync(mnemonic);

const paths = {
    BSC: "m/44'/60'/0'/0/0",
    TRON: "m/44'/195'/0'/0/0"
};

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

for (const [network, path] of Object.entries(paths)) {
    const scureNode = HDKey
        .fromMasterSeed(seed)
        .derive(path);

    const ethersNode = HDNodeWallet.fromPhrase(
        mnemonic,
        "",
        path
    );

    const scurePrivateKey = Buffer
        .from(scureNode.privateKey)
        .toString("hex");

    const ethersPrivateKey = ethersNode.privateKey
        .replace(/^0x/, "")
        .toLowerCase();

    check(`${network}: independent private-key derivation`, () => {
        assert.equal(scurePrivateKey, ethersPrivateKey);
    });

    if (network === "BSC") {
        const scureAddress = computeAddress(
            "0x" + scurePrivateKey
        );

        check("BSC: independent address derivation", () => {
            assert.equal(
                scureAddress,
                ethersNode.address
            );
        });
    }

    if (network === "TRON") {
        const scureAddress = TronWeb.address.fromPrivateKey(
            scurePrivateKey
        );

        check("TRON: independent address derivation", () => {
            assert.equal(
                scureAddress,
                "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH"
            );
        });
    }
}

console.log("\n===== CHAIN COMPATIBILITY SUMMARY =====");
console.log("Passed:", passed);
console.log("Failed:", failed);

if (failed > 0) process.exitCode = 1;
