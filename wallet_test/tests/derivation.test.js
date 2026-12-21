const assert = require("node:assert/strict");

const { mnemonicToSeedSync, validateMnemonic } =
    require("@scure/bip39");

const { wordlist } =
    require("@scure/bip39/wordlists/english.js");

const { HDKey } = require("@scure/bip32");
const { HDNodeWallet } = require("ethers");
const { TronWeb } = require("tronweb");

const phrase =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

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

check("BIP39 mnemonic validity", () => {
    assert.equal(validateMnemonic(phrase, wordlist), true);
});

check("BSC and TRON derivation comparison", () => {
    const seed = mnemonicToSeedSync(phrase);
    const root = HDKey.fromMasterSeed(seed);

    const networks = [
        "m/44'/60'/0'/0/",
        "m/44'/195'/0'/0/"
    ];

    for (const basePath of networks) {
        for (let index = 0; index < 3; index++) {
            const path = basePath + index;
            const scureNode = root.derive(path);

            const ethersWallet = HDNodeWallet.fromPhrase(
                phrase, "", path
            );

            const scureKey = Buffer
                .from(scureNode.privateKey)
                .toString("hex");

            const ethersKey = ethersWallet.privateKey
                .replace(/^0x/, "")
                .toLowerCase();

            assert.equal(scureKey, ethersKey, path);
        }
    }
});

check("BSC known address", () => {
    const wallet = HDNodeWallet.fromPhrase(
        phrase, "", "m/44'/60'/0'/0/0"
    );

    assert.equal(
        wallet.address,
        "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
    );
});

check("TRON known address and format", () => {
    const seed = mnemonicToSeedSync(phrase);
    const root = HDKey.fromMasterSeed(seed);
    const node = root.derive("m/44'/195'/0'/0/0");

    const privateKey = Buffer
        .from(node.privateKey)
        .toString("hex");

    const address = TronWeb.address.fromPrivateKey(privateKey);

    assert.equal(
        address,
        "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH"
    );

    assert.equal(TronWeb.isAddress(address), true);
});

console.log("\n===== FINAL SUMMARY =====");
console.log("Passed:", passed);
console.log("Failed:", failed);

if (failed > 0) process.exitCode = 1;
