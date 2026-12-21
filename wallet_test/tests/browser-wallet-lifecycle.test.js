"use strict";

const assert = require("assert");
const { indexedDB } = require("fake-indexeddb");

const { createWallet, unlockWallet } =
  require("../core/wallet-service");

const { createIndexedDBVaultStore } =
  require("../core/indexeddb-vault-store");

(async () => {
  console.log("===== FULL WALLET LIFECYCLE =====");

  const dbName = "wallet-lifecycle-" + Date.now();
  const password = "Wallet-Test-2026!";

  const store = createIndexedDBVaultStore({
    indexedDB,
    dbName
  });

  const created = await createWallet(password, 3);
  console.log("1. Wallet creation: PASS");

  await store.save(created.vault);
  console.log("2. Encrypted vault saved: PASS");

  const stored = await store.load();
  assert.deepStrictEqual(stored, created.vault);
  console.log("3. Vault persistence: PASS");

  const restored = await unlockWallet(stored, password);
  console.log("4. Wallet unlock: PASS");

  assert.strictEqual(
    restored.recoveryPhrase,
    created.recoveryPhrase
  );
  console.log("5. Recovery phrase consistency: PASS");

  assert.deepStrictEqual(
    restored.accounts,
    created.accounts
  );
  console.log("6. Address consistency: PASS");

  for (const account of restored.accounts) {
    assert.ok(account.BSC.address);
    assert.ok(account.TRON.address);
  }
  console.log("7. TRON and BSC accounts: PASS");

  await assert.rejects(
    () => unlockWallet(stored, "Wrong-Password")
  );
  console.log("8. Wrong password rejection: PASS");

  await store.clear();
  assert.strictEqual(await store.load(), null);
  console.log("9. Vault deletion: PASS");

  console.log("ALL LIFECYCLE TESTS PASSED");
})().catch(error => {
  console.error("TEST FAILURE:", error);
  process.exitCode = 1;
});
