"use strict";

const assert = require("assert");
const { indexedDB } = require("fake-indexeddb");

const {
  createIndexedDBVaultStore
} = require("../core/indexeddb-vault-store");

(async () => {
  console.log("===== INDEXEDDB VAULT STORE TESTS =====");

  const store = createIndexedDBVaultStore({
    indexedDB,
    dbName: "wallet-test-" + Date.now()
  });

  const vault = {
    version: 1,
    kdf: "PBKDF2-SHA256",
    iterations: 600000,
    cipher: "AES-256-GCM",
    salt: "AAAAAAAAAAAAAAAAAAAAAA",
    iv: "AAAAAAAAAAAAAAAA",
    ciphertext: "AAAAAAAAAAAAAAAAAAAAAA"
  };

  assert.strictEqual(await store.load(), null);
  console.log("Empty database: PASS");

  assert.strictEqual(await store.save(vault), true);
  console.log("Vault saving: PASS");

  const loaded = await store.load();
  assert.deepStrictEqual(loaded, vault);
  console.log("Vault loading: PASS");

  assert.strictEqual(
    Object.hasOwn(loaded, "recoveryPhrase"),
    false
  );
  assert.strictEqual(
    Object.hasOwn(loaded, "password"),
    false
  );
  console.log("No plaintext secrets in envelope: PASS");

  await assert.rejects(
    () => store.save({ recoveryPhrase: "secret" }),
    /Invalid encrypted vault/
  );
  console.log("Plaintext rejection: PASS");

  assert.strictEqual(await store.clear(), true);
  assert.strictEqual(await store.load(), null);
  console.log("Vault deletion: PASS");


  const source = createIndexedDBVaultStore({
    indexedDB,
    dbName: "backup-source-" + Date.now()
  });

  const target = createIndexedDBVaultStore({
    indexedDB,
    dbName: "backup-target-" + Date.now()
  });

  await source.save(vault);
  await source.saveAs("backup-wallet-1", vault);
  await source.rename("backup-wallet-1", "محفظة الاختبار");

  const backup = await source.exportAll();

  assert.strictEqual(backup.format, "LEGALNET_WALLET_BACKUP");
  assert.strictEqual(backup.version, 1);
  assert.strictEqual(backup.wallets.length, 2);
  assert.strictEqual(
    backup.wallets.find(item => item.id === "backup-wallet-1").name,
    "محفظة الاختبار"
  );
  console.log("Export all wallets: PASS");

  const imported = await target.importAll(backup);
  assert.strictEqual(imported.imported, 2);
  assert.deepStrictEqual(await target.load(), vault);
  assert.deepStrictEqual(
    await target.loadById("backup-wallet-1"),
    vault
  );
  assert.strictEqual(
    await target.getName("backup-wallet-1"),
    "محفظة الاختبار"
  );
  console.log("Import and restore: PASS");

  const conflictBackup = {
    ...backup,
    wallets: [
      ...backup.wallets,
      {
        id: "new-wallet-must-not-import",
        name: "محفظة إضافية",
        vault
      }
    ]
  };

  await assert.rejects(
    () => target.importAll(conflictBackup),
    /Wallet ID conflict/
  );

  assert.strictEqual(
    await target.loadById("new-wallet-must-not-import"),
    null
  );
  console.log("Conflict rejection without partial import: PASS");

  const invalidBackup = {
    ...backup,
    wallets: [{
      id: "invalid-wallet",
      name: "محفظة تالفة",
      vault: { recoveryPhrase: "secret" }
    }]
  };

  await assert.rejects(
    () => target.importAll(invalidBackup),
    /Invalid encrypted vault/
  );

  assert.strictEqual(await target.loadById("invalid-wallet"), null);
  console.log("Invalid backup rejection: PASS");

  console.log("ALL INDEXEDDB TESTS PASSED");
})().catch(error => {
  console.error("TEST FAILURE:", error);
  process.exitCode = 1;
});
