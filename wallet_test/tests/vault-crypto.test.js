"use strict";

const assert = require("node:assert/strict");

const {
  encryptVault,
  decryptVault
} = require("../core/vault-crypto");

(async () => {
  const password = "Test-Wallet-Password-2026";

  const payload = {
    walletId: "test-wallet-001",
    chains: ["TRON", "BSC"],
    accounts: {
      tron: "TEST_TRON_ADDRESS",
      bsc: "TEST_BSC_ADDRESS"
    }
  };

  console.log("===== VAULT CRYPTO TESTS =====");

  const encrypted = await encryptVault(payload, password);

  assert.equal(encrypted.version, 1);
  assert.equal(encrypted.kdf, "PBKDF2-SHA256");
  assert.equal(encrypted.cipher, "AES-256-GCM");
  console.log("Envelope format: PASS");

  const decrypted = await decryptVault(encrypted, password);

  assert.deepEqual(decrypted, payload);
  console.log("Encryption/decryption roundtrip: PASS");

  const encryptedAgain = await encryptVault(payload, password);

  assert.notEqual(encrypted.salt, encryptedAgain.salt);
  assert.notEqual(encrypted.iv, encryptedAgain.iv);
  assert.notEqual(encrypted.ciphertext, encryptedAgain.ciphertext);
  console.log("Random salt and IV: PASS");

  await assert.rejects(
    () => decryptVault(encrypted, "Wrong-Password"),
    /Unable to decrypt vault/
  );
  console.log("Wrong password rejection: PASS");

  const tampered = { ...encrypted };
  const bytes = tampered.ciphertext.split("");

  bytes[0] = bytes[0] === "A" ? "B" : "A";
  tampered.ciphertext = bytes.join("");

  await assert.rejects(
    () => decryptVault(tampered, password),
    /Unable to decrypt vault/
  );
  console.log("Tamper detection: PASS");

  await assert.rejects(
    () => encryptVault(null, password),
    /payload/
  );
  console.log("Invalid payload rejection: PASS");

  await assert.rejects(
    () => decryptVault(encrypted, ""),
    /Unable to decrypt vault/
  );
  console.log("Empty password rejection: PASS");

  console.log("==============================");
  console.log("ALL VAULT TESTS PASSED");
})().catch(error => {
  console.error("TEST FAILURE:", error.message);
  process.exitCode = 1;
});
