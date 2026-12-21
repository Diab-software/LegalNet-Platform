const assert = require("node:assert/strict");

const {
    validateMnemonic
} = require("@scure/bip39");

const {
    wordlist
} = require("@scure/bip39/wordlists/english.js");

const valid =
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

check("Valid BIP39 mnemonic accepted", () => {
    assert.equal(validateMnemonic(valid, wordlist), true);
});

check("Invalid dictionary word rejected", () => {
    const phrase = valid.replace("about", "notaword");
    assert.equal(validateMnemonic(phrase, wordlist), false);
});

check("Invalid checksum rejected", () => {
    const phrase = valid.replace(/about$/, "abandon");
    assert.equal(validateMnemonic(phrase, wordlist), false);
});

check("11-word mnemonic rejected", () => {
    const phrase = valid.split(" ").slice(0, 11).join(" ");
    assert.equal(validateMnemonic(phrase, wordlist), false);
});

check("13-word mnemonic rejected", () => {
    const phrase = valid + " abandon";
    assert.equal(validateMnemonic(phrase, wordlist), false);
});

console.log("\n===== INVALID MNEMONIC SUMMARY =====");
console.log("Passed:", passed);
console.log("Failed:", failed);

if (failed > 0) process.exitCode = 1;
