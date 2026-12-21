const assert = require("node:assert/strict");

const {
    entropyToMnemonic,
    mnemonicToEntropy
} = require("@scure/bip39");

const {
    wordlist
} = require("@scure/bip39/wordlists/english.js");

const lengths = [16, 20, 24, 28, 32];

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

for (const length of lengths) {
    check(`Entropy roundtrip: ${length} bytes`, () => {
        const original = Buffer.alloc(length);

        for (let i = 0; i < length; i++) {
            original[i] = (i * 37 + 19) % 256;
        }

        const mnemonic = entropyToMnemonic(original, wordlist);
        const recovered = mnemonicToEntropy(mnemonic, wordlist);

        assert.deepEqual(
            Buffer.from(recovered),
            original
        );
    });
}

console.log("\n===== ENTROPY ROUNDTRIP SUMMARY =====");
console.log("Passed:", passed);
console.log("Failed:", failed);

if (failed > 0) process.exitCode = 1;
