const assert = require("node:assert/strict");
const { HDKey } = require("@scure/bip32");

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

check("Minimum valid seed: 16 bytes", () => {
    const root = HDKey.fromMasterSeed(Buffer.alloc(16, 1));
    assert.ok(root.privateKey);
});

check("Maximum valid seed: 64 bytes", () => {
    const root = HDKey.fromMasterSeed(Buffer.alloc(64, 1));
    assert.ok(root.privateKey);
});

check("Seed shorter than 16 bytes is rejected", () => {
    assert.throws(() => {
        HDKey.fromMasterSeed(Buffer.alloc(15, 1));
    });
});

check("Seed longer than 64 bytes is rejected", () => {
    assert.throws(() => {
        HDKey.fromMasterSeed(Buffer.alloc(65, 1));
    });
});

check("Empty seed is rejected", () => {
    assert.throws(() => {
        HDKey.fromMasterSeed(Buffer.alloc(0));
    });
});

console.log("\n===== SEED LENGTH SUMMARY =====");
console.log("Passed:", passed);
console.log("Failed:", failed);

if (failed > 0) process.exitCode = 1;
