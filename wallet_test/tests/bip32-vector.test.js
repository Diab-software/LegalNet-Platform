const assert = require("node:assert/strict");
const { HDKey } = require("@scure/bip32");

const seed = Buffer.from(
    "000102030405060708090a0b0c0d0e0f",
    "hex"
);

const expectedPrivateKey =
    "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35";

const expectedChainCode =
    "873dff81c02f525623fd1fe5167eac3a55a049de3d314bb42ee227ffed37d508";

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

check("BIP32 master private key vector", () => {
    assert.equal(
        Buffer.from(root.privateKey).toString("hex"),
        expectedPrivateKey
    );
});

check("BIP32 master chain code vector", () => {
    assert.equal(
        Buffer.from(root.chainCode).toString("hex"),
        expectedChainCode
    );
});

console.log("\n===== BIP32 TEST SUMMARY =====");
console.log("Passed:", passed);
console.log("Failed:", failed);

if (failed > 0) process.exitCode = 1;
