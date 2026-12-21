const assert = require("node:assert/strict");
const { mnemonicToSeedSync } = require("@scure/bip39");

const mnemonic =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

const expectedSeed =
    "c55257c360c07c72029aebc1b53c05ed" +
    "0362ada38ead3e3e9efa3708e5349553" +
    "1f09a6987599d18264c1e1c92f2cf141" +
    "630c7a3c4ab7c81b2f001698e7463b04";

const actualSeed = Buffer.from(
    mnemonicToSeedSync(mnemonic, "TREZOR")
).toString("hex");

try {
    assert.equal(actualSeed, expectedSeed);
    console.log("PASS: Official BIP39 seed vector");
    console.log("PASS: Seed length is 64 bytes");
    console.log("===== RESULT: 2 PASS, 0 FAIL =====");
} catch (error) {
    console.log("FAIL: BIP39 seed vector");
    console.log(error.message);
    process.exitCode = 1;
}
