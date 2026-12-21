const assert = require("node:assert/strict");
const { HDKey } = require("@scure/bip32");

const seed = Buffer.from(
    "000102030405060708090a0b0c0d0e0f",
    "hex"
);

const root = HDKey.fromMasterSeed(seed);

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

check("Maximum non-hardened index is valid", () => {
    const child = root.deriveChild(0x7fffffff);
    assert.equal(child.index, 0x7fffffff);
});

check("First hardened index is valid", () => {
    const child = root.deriveChild(0x80000000);
    assert.equal(child.index, 0x80000000);
});

check("Maximum hardened index is valid", () => {
    const child = root.deriveChild(0xffffffff);
    assert.equal(child.index, 0xffffffff);
});

check("Index above uint32 range is rejected", () => {
    assert.throws(() => {
        root.deriveChild(0x100000000);
    });
});

check("Negative index is rejected", () => {
    assert.throws(() => {
        root.deriveChild(-1);
    });
});

console.log("\n===== INDEX BOUNDARIES SUMMARY =====");
console.log("Passed:", passed);
console.log("Failed:", failed);

if (failed > 0) process.exitCode = 1;
