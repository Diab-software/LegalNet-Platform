"use strict";

const assert = require("assert");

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

(() => {
  console.log("===== VAULT STORE TESTS =====");

  const store = createVaultStore(storage);

  const vault = Object.freeze({
    version: 1,
    kdf: "PBKDF2-SHA256",
    iterations: 600000,
    cipher: "AES-256-GCM",
    salt: "abcdefghijklmnop",
    iv: "abcdefghijkl",
    ciphertext: "encrypted-data"
  });

  assert.strictEqual(store.load(), null);
  console.log("Empty storage: PASS");

  assert.strictEqual(store.save(vault), true);
  console.log("Vault saving: PASS");

  const loaded = store.load();

  assert.deepStrictEqual(loaded, vault);
  console.log("Vault loading: PASS");

  assert.strictEqual(
    Object.prototype.hasOwnProperty.call(
      loaded,
      "recoveryPhrase"
    ),
    false
  );
  console.log("No recovery phrase in stored envelope: PASS");

  assert.strictEqual(
    Object.prototype.hasOwnProperty.call(
      loaded,
      "password"
    ),
    false
  );
  console.log("No password in stored envelope: PASS");

  assert.throws(
    () => store.save({
      recoveryPhrase: "secret phrase"
    }),
    /Invalid encrypted vault/
  );
  console.log("Reject plaintext data: PASS");

  memory.set(
    "legalnet.wallet.vault.v1",
    "{invalid-json"
  );

  assert.throws(
    () => store.load(),
    /Stored vault is corrupted/
  );
  console.log("Corrupted storage rejection: PASS");

  memory.clear();

  store.save(vault);
  assert.strictEqual(store.clear(), true);
  assert.strictEqual(store.load(), null);
  console.log("Vault deletion: PASS");

  assert.throws(
    () => createVaultStore(null),
    /Invalid storage adapter/
  );
  console.log("Invalid storage adapter rejection: PASS");

  console.log("==============================");
  console.log("ALL VAULT STORE TESTS PASSED");
})();
