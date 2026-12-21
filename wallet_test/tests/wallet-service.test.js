"use strict";

const assert = require("node:assert/strict");

const {
  createWallet,
  unlockWallet,
  extendWallet
} = require("../core/wallet-service");

(async () => {
  console.log("===== WALLET SERVICE TESTS =====");

  const password = "Test-Password-2026!";

  const created = await createWallet(password, 1);

  assert.equal(created.accounts.length, 1);
  console.log("Wallet creation: PASS");

  const extended = await extendWallet(
    created.vault,
    password,
    5
  );

  assert.equal(extended.accounts.length, 5);
  assert.equal(extended.accountCount, 5);
  console.log("Extend to five accounts: PASS");

  assert.deepEqual(
    extended.accounts[0],
    created.accounts[0]
  );
  console.log("Original account unchanged: PASS");

  assert.equal(
    new Set(extended.accounts.map(a => a.BSC.address)).size,
    5
  );
  assert.equal(
    new Set(extended.accounts.map(a => a.TRON.address)).size,
    5
  );
  console.log("Unique addresses: PASS");

  const restored = await unlockWallet(
    extended.vault,
    password
  );

  assert.deepEqual(restored.accounts, extended.accounts);
  console.log("Extended vault restoration: PASS");

  await assert.rejects(
    () => extendWallet(created.vault, "Wrong-Password", 5),
    /Unable to decrypt vault/
  );
  console.log("Wrong password rejection: PASS");

  await assert.rejects(
    () => extendWallet(created.vault, password, 1),
    /New account count must be greater/
  );
  console.log("Reject unchanged count: PASS");

  await assert.rejects(
    () => extendWallet(created.vault, password, 101),
    /Invalid account count/
  );
  console.log("Reject count above 100: PASS");

  const originalStillWorks = await unlockWallet(
    created.vault,
    password
  );

  assert.equal(originalStillWorks.accounts.length, 1);
  console.log("Original vault remains unchanged: PASS");

  console.log("===============================");
  console.log("ALL WALLET SERVICE TESTS PASSED");
})().catch(error => {
  console.error("TEST FAILURE:", error);
  process.exitCode = 1;
});
