const assert = require("node:assert/strict");
const { mnemonicToSeedSync } = require("@scure/bip39");
const { HDNodeWallet } = require("ethers");

const phrase =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

function derive(passphrase) {
    const seed = mnemonicToSeedSync(phrase, passphrase);
    const wallet = HDNodeWallet.fromPhrase(
        phrase,
        passphrase,
        "m/44'/60'/0'/0/0"
    );

    return {
        seed: seed.toString("hex"),
        address: wallet.address
    };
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

check("Empty passphrase recovery is deterministic", () => {
    assert.equal(derive("").address, derive("").address);
});

check("Passphrase recovery is deterministic", () => {
    assert.equal(
        derive("LegalNet-Test").address,
        derive("LegalNet-Test").address
    );
});

check("Different passphrases produce different addresses", () => {
    assert.notEqual(
        derive("LegalNet-Test").address,
        derive("LegalNet-Test-2").address
    );
});

check("Empty and non-empty passphrases produce different addresses", () => {
    assert.notEqual(
        derive("").address,
        derive("LegalNet-Test").address
    );
});

console.log("\n===== PASSPHRASE TEST SUMMARY =====");
console.log("Passed:", passed);
console.log("Failed:", failed);

if (failed > 0) process.exitCode = 1;
