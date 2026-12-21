const assert = require("node:assert/strict");
const { HDKey } = require("@scure/bip32");

const seed = Buffer.from(
    "000102030405060708090a0b0c0d0e0f",
    "hex"
);

const root = HDKey.fromMasterSeed(seed);

// اشتقاق الأب الخاص: m/0'
const privateParent = root.derive("m/0'");

// تحويل الأب إلى مفتاح عام فقط
const publicParent = HDKey.fromExtendedKey(
    privateParent.publicExtendedKey
);

// اشتقاق الابن من المفتاح الخاص
const privateChild = privateParent.derive("m/1");

// اشتقاق الابن نفسه من المفتاح العام
const publicChild = publicParent.derive("m/1");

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

check("Public derivation matches private derivation", () => {
    assert.equal(
        publicChild.publicExtendedKey,
        privateChild.publicExtendedKey
    );
});

check("Public child has no private key", () => {
    assert.equal(publicChild.privateKey, null);
});

check("Public child depth", () => {
    assert.equal(publicChild.depth, 2);
});

check("Public child index", () => {
    assert.equal(publicChild.index, 1);
});

console.log("\n===== CKDPUB TEST SUMMARY =====");
console.log("Passed:", passed);
console.log("Failed:", failed);

if (failed > 0) process.exitCode = 1;
