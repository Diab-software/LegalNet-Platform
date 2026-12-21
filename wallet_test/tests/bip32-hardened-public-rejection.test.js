const assert = require("node:assert/strict");
const { HDKey } = require("@scure/bip32");

const seed = Buffer.from(
    "000102030405060708090a0b0c0d0e0f",
    "hex"
);

const root = HDKey.fromMasterSeed(seed);
const privateParent = root.derive("m/0'");
const publicParent = HDKey.fromExtendedKey(
    privateParent.publicExtendedKey
);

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

check("Hardened derivation rejected from public key", () => {
    assert.throws(() => {
        publicParent.derive("m/1'");
    });
});

check("Non-hardened derivation still works", () => {
    const child = publicParent.derive("m/1");
    assert.ok(child.publicKey);
});

check("Public parent remains without private key", () => {
    assert.equal(publicParent.privateKey, null);
});

console.log("\n===== HARDENED PUBLIC REJECTION SUMMARY =====");
console.log("Passed:", passed);
console.log("Failed:", failed);

if (failed > 0) process.exitCode = 1;
