"use strict";

const assert = require("assert");

const {
  createWallet,
  unlockWallet
} = require("../core/wallet-service");

const {
  createVaultStore
} = require("../core/vault-store");

const memory = new Map();

const storage = {
  getItem(key) {
    return memory.has(key) ? memory.get(key) : null;
  },
  setItem(key, value) {
    memory.set(key, String(value));
  },
  removeItem(key) {
    memory.delete(key);
  }
};

(async () => {
  console.log("===== WALLET LIFECYCLE TESTS =====");

  const store = createVaultStore(storage);
  const password = "Lifecycle-Test-2026!";

  const created = await createWallet(password, 3);
  console.log("1. Create wallet: PASS");

  store.save(created.vault);
  console.log("2. Save encrypted vault: PASS");

  const savedVault = store.load();

  assert.ok(savedVault);
  console.log("3. Load encrypted vault: PASS");

  const restored = await unlockWallet(
    savedVault,
    password
  );
  console.log("4. Unlock wallet: PASS");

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

  assert.strictEqual(restored.accounts.length, 3);
  console.log("7. Account count consistency: PASS");

  store.clear();

  assert.strictEqual(store.load(), null);
  console.log("8. Vault deletion: PASS");

  console.log("=================================");
  console.log("ALL WALLET LIFECYCLE TESTS PASSED");
})().catch(error => {
  console.error("TEST FAILURE:", error.message);
  process.exitCode = 1;
});
