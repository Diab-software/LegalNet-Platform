const assert = require("node:assert/strict");

const {
    mnemonicToSeedSync
} = require("@scure/bip39");

const mnemonic =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

// é بصيغة Unicode المركبة
const composed = "\u00e9";

// e + combining acute accent
const decomposed = "e\u0301";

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

const seedComposed = mnemonicToSeedSync(
    mnemonic,
    composed
);

const seedDecomposed = mnemonicToSeedSync(
    mnemonic,
    decomposed
);

check("Unicode NFKD passphrase equivalence", () => {
    assert.deepEqual(
        Buffer.from(seedComposed),
        Buffer.from(seedDecomposed)
    );
});

check("Passphrase normalization is deterministic", () => {
    const repeated = mnemonicToSeedSync(
        mnemonic,
        composed
    );

    assert.deepEqual(
        Buffer.from(seedComposed),
        Buffer.from(repeated)
    );
});

check("Different normalized passphrases produce different seeds", () => {
    const different = mnemonicToSeedSync(
        mnemonic,
        "different-passphrase"
    );

    assert.notDeepEqual(
        Buffer.from(seedComposed),
        Buffer.from(different)
    );
});

console.log("\n===== PASSPHRASE NORMALIZATION SUMMARY =====");
console.log("Passed:", passed);
console.log("Failed:", failed);

if (failed > 0) process.exitCode = 1;
