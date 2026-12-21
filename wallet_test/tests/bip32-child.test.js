const assert = require("node:assert/strict");
const { HDKey } = require("@scure/bip32");

const seed = Buffer.from(
    "000102030405060708090a0b0c0d0e0f",
    "hex"
);

const expectedChild =
    "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7";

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

const root = HDKey.fromMasterSeed(seed);
const child = root.derive("m/0'");

check("BIP32 hardened child extended private key", () => {
    assert.equal(child.privateExtendedKey, expectedChild);
});

check("BIP32 child depth", () => {
    assert.equal(child.depth, 1);
});

check("BIP32 child index", () => {
    assert.equal(child.index, 0x80000000);
});

console.log("\n===== CHILD DERIVATION SUMMARY =====");
console.log("Passed:", passed);
console.log("Failed:", failed);

if (failed > 0) process.exitCode = 1;
