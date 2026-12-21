const assert = require("node:assert/strict");
const { HDKey } = require("@scure/bip32");

const seed = Buffer.from(
    "000102030405060708090a0b0c0d0e0f",
    "hex"
);

const expectedPrivate =
    "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs";

const expectedPublic =
    "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ";

const root = HDKey.fromMasterSeed(seed);
const child = root.derive("m/0'/1");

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

check("BIP32 non-hardened child private vector", () => {
    assert.equal(child.privateExtendedKey, expectedPrivate);
});

check("BIP32 non-hardened child public vector", () => {
    assert.equal(child.publicExtendedKey, expectedPublic);
});

check("BIP32 child depth", () => {
    assert.equal(child.depth, 2);
});

check("BIP32 child index", () => {
    assert.equal(child.index, 1);
});

console.log("\n===== NON-HARDENED TEST SUMMARY =====");
console.log("Passed:", passed);
console.log("Failed:", failed);

if (failed > 0) process.exitCode = 1;
