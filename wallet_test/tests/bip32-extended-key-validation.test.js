const assert = require("node:assert/strict");
const { HDKey } = require("@scure/bip32");

const seed = Buffer.from(
    "000102030405060708090a0b0c0d0e0f",
    "hex"
);

const root = HDKey.fromMasterSeed(seed);

const validPrivate = root.privateExtendedKey;
const validPublic = root.publicExtendedKey;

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

check("Valid private extended key import", () => {
    const imported = HDKey.fromExtendedKey(validPrivate);

    assert.equal(
        imported.privateExtendedKey,
        validPrivate
    );
});

check("Valid public extended key import", () => {
    const imported = HDKey.fromExtendedKey(validPublic);

    assert.equal(
        imported.publicExtendedKey,
        validPublic
    );
});

check("Imported public key contains no private key", () => {
    const imported = HDKey.fromExtendedKey(validPublic);

    assert.equal(imported.privateKey, null);
});

check("Corrupted extended key checksum is rejected", () => {
    const corrupted =
        validPublic.slice(0, -1) +
        (validPublic.endsWith("1") ? "2" : "1");

    assert.throws(() => {
        HDKey.fromExtendedKey(corrupted);
    });
});

check("Malformed Base58 characters are rejected", () => {
    assert.throws(() => {
        HDKey.fromExtendedKey("0OIl");
    });
});

check("Truncated extended key is rejected", () => {
    assert.throws(() => {
        HDKey.fromExtendedKey(validPublic.slice(0, 20));
    });
});

console.log("\n===== EXTENDED KEY VALIDATION SUMMARY =====");
console.log("Passed:", passed);
console.log("Failed:", failed);

if (failed > 0) process.exitCode = 1;
