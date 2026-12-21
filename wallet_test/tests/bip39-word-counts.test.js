const assert = require("node:assert/strict");

const {
    entropyToMnemonic,
    validateMnemonic
} = require("@scure/bip39");

const {
    wordlist
} = require("@scure/bip39/wordlists/english.js");

const cases = [
    { bytes: 16, words: 12 },
    { bytes: 20, words: 15 },
    { bytes: 24, words: 18 },
    { bytes: 28, words: 21 },
    { bytes: 32, words: 24 }
];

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

for (const item of cases) {
    check(`${item.words}-word mnemonic generation and validation`, () => {
        const entropy = Buffer.alloc(item.bytes, 1);
        const mnemonic = entropyToMnemonic(entropy, wordlist);

        assert.equal(mnemonic.split(" ").length, item.words);
        assert.equal(validateMnemonic(mnemonic, wordlist), true);
    });
}

console.log("\n===== BIP39 WORD COUNTS SUMMARY =====");
console.log("Passed:", passed);
console.log("Failed:", failed);

if (failed > 0) process.exitCode = 1;
