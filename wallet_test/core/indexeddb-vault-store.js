"use strict";

const { validateEnvelope } = require("./vault-store");

const DB_NAME = "independent-wallet";
const DB_VERSION = 1;
const STORE_NAME = "vaults";
const LEGACY_KEY = "wallet-vault-v1";
const WALLET_PREFIX = "wallet-vault-v2:";
const NAME_PREFIX = "wallet-name-v1:";


function validateBackupEnvelope(vault) {
  validateEnvelope(vault);

  const expected = [
    "version", "kdf", "iterations", "cipher",
    "salt", "iv", "ciphertext"
  ];

  const keys = Object.keys(vault).sort();
  if (
    keys.length !== expected.length ||
    keys.join("|") !== expected.slice().sort().join("|")
  ) {
    throw new Error("Invalid encrypted vault fields");
  }

  function decodedLength(value) {
    if (
      typeof value !== "string" ||
      !/^[A-Za-z0-9_-]+$/.test(value) ||
      value.length % 4 === 1
    ) {
      throw new Error("Invalid encrypted vault encoding");
    }

    const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(base64 + "=".repeat((4 - base64.length % 4) % 4));
    const bytes = new Uint8Array(binary.length);

    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }

    let canonical = "";
    for (const byte of bytes) canonical += String.fromCharCode(byte);

    const encoded = btoa(canonical)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");

    if (encoded !== value) {
      throw new Error("Invalid encrypted vault encoding");
    }

    return bytes.length;
  }

  if (
    decodedLength(vault.salt) !== 16 ||
    decodedLength(vault.iv) !== 12 ||
    decodedLength(vault.ciphertext) < 16 ||
    decodedLength(vault.ciphertext) > 1024 * 1024 + 16
  ) {
    throw new Error("Invalid encrypted vault lengths");
  }

  return true;
}

function createIndexedDBVaultStore(options = {}) {
  const indexedDB = options.indexedDB || globalThis.indexedDB;

  if (!indexedDB || typeof indexedDB.open !== "function") {
    throw new Error("IndexedDB is unavailable");
  }

  const dbName = options.dbName || DB_NAME;
  let dbPromise;

  function openDatabase() {
    if (dbPromise) return dbPromise;

    dbPromise = new Promise((resolve, reject) => {
      const request = indexedDB.open(dbName, DB_VERSION);

      request.onupgradeneeded = () => {
        const db = request.result;

        if (!db.objectStoreNames.contains(STORE_NAME)) {
          db.createObjectStore(STORE_NAME);
        }
      };

      request.onsuccess = () => resolve(request.result);
      request.onerror = () => {
        dbPromise = null;
        reject(new Error("Unable to open wallet database"));
      };
      request.onblocked = () => {
        dbPromise = null;
        reject(new Error("Wallet database opening is blocked"));
      };
    });

    return dbPromise;
  }

  async function runTransaction(mode, operation) {
    const db = await openDatabase();

    return new Promise((resolve, reject) => {
      let result;
      let settled = false;

      const transaction = db.transaction(STORE_NAME, mode);
      const store = transaction.objectStore(STORE_NAME);

      transaction.oncomplete = () => {
        if (!settled) resolve(result);
      };

      transaction.onerror = () => {
        if (!settled) {
          settled = true;
          reject(new Error("Wallet storage transaction failed"));
        }
      };

      transaction.onabort = () => {
        if (!settled) {
          settled = true;
          reject(new Error("Wallet storage transaction aborted"));
        }
      };

      try {
        const request = operation(store);

        request.onsuccess = () => {
          result = request.result;
        };

        request.onerror = () => {
          if (!settled) {
            settled = true;
            reject(new Error("Wallet storage request failed"));
          }
        };
      } catch {
        settled = true;
        transaction.abort();
        reject(new Error("Wallet storage operation failed"));
      }
    });
  }

  function validateId(id) {
    if (
      typeof id !== "string" ||
      !/^[a-zA-Z0-9_-]{1,80}$/.test(id)
    ) {
      throw new Error("Invalid wallet ID");
    }
  }

  function walletKey(id) {
    validateId(id);
    return WALLET_PREFIX + id;
  }

  async function saveAs(id, vault) {
    validateEnvelope(vault);

    await runTransaction("readwrite", store =>
      store.put(vault, walletKey(id))
    );

    return true;
  }

  async function loadById(id) {
    const vault = await runTransaction("readonly", store =>
      store.get(walletKey(id))
    );

    if (vault === undefined) return null;

    validateEnvelope(vault);
    return Object.freeze(vault);
  }

  async function rename(id, name) {
    if (
      typeof name !== "string" ||
      name.trim().length < 1 ||
      name.trim().length > 40
    ) {
      throw new Error("Wallet name must be 1-40 characters");
    }

    validateId(id);

    await runTransaction("readwrite", store =>
      store.put(name.trim(), NAME_PREFIX + id)
    );

    return true;
  }

  async function getName(id) {
    validateId(id);

    const name = await runTransaction("readonly", store =>
      store.get(NAME_PREFIX + id)
    );

    return typeof name === "string" ? name : null;
  }

  async function deleteById(id) {
    await runTransaction("readwrite", store => {
      store.delete(walletKey(id));
      store.delete(NAME_PREFIX + id);
      return store.get(walletKey(id));
    });

    return true;
  }

  async function list() {
    const keys = await runTransaction("readonly", store =>
      store.getAllKeys()
    );

    const ids = keys
      .filter(key =>
        typeof key === "string" &&
        key.startsWith(WALLET_PREFIX)
      )
      .map(key => key.slice(WALLET_PREFIX.length));

    const wallets = await Promise.all(
      ids.map(async id => ({
        id,
        vault: await loadById(id)
      }))
    );

    // المحفظة القديمة تبقى ظاهرة دون نقلها أو حذفها.
    if (keys.includes(LEGACY_KEY)) {
      wallets.unshift({
        id: "legacy-default",
        name: await getName("legacy-default") || "المحفظة القديمة",
        vault: await load()
      });
    }

    const validWallets = wallets.filter(item => item.vault !== null);

    for (const item of validWallets) {
      if (!item.name) {
        item.name = await getName(item.id) || "محفظة جديدة";
      }
    }

    return validWallets;
  }

  // واجهة التوافق مع الإصدار القديم.
  async function save(vault) {
    validateEnvelope(vault);

    await runTransaction("readwrite", store =>
      store.put(vault, LEGACY_KEY)
    );

    return true;
  }

  async function load() {
    const vault = await runTransaction("readonly", store =>
      store.get(LEGACY_KEY)
    );

    if (vault === undefined) return null;

    validateEnvelope(vault);
    return Object.freeze(vault);
  }

  async function clear() {
    await runTransaction("readwrite", store =>
      store.delete(LEGACY_KEY)
    );

    return true;
  }


  async function exportAll() {
    const wallets = await list();

    if (wallets.length > 100) {
      throw new Error("Too many wallets to export");
    }

    for (const item of wallets) {
      validateId(item.id);
      validateBackupEnvelope(item.vault);

      if (
        typeof item.name !== "string" ||
        item.name.trim().length < 1 ||
        item.name.trim().length > 40
      ) {
        throw new Error("Invalid wallet name in storage");
      }
    }

    return {
      format: "LEGALNET_WALLET_BACKUP",
      version: 1,
      createdAt: new Date().toISOString(),
      wallets: wallets.map(item => ({
        id: item.id,
        name: item.name.trim(),
        vault: item.vault
      }))
    };
  }

  async function importAll(backup) {
    if (
      !backup ||
      typeof backup !== "object" ||
      Array.isArray(backup) ||
      backup.format !== "LEGALNET_WALLET_BACKUP" ||
      backup.version !== 1 ||
      !Array.isArray(backup.wallets) ||
      backup.wallets.length < 1 ||
      backup.wallets.length > 100
    ) {
      throw new Error("Invalid wallet backup file");
    }

    const seen = new Set();

    for (const item of backup.wallets) {
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        throw new Error("Invalid wallet backup entry");
      }

      validateId(item.id);

      if (seen.has(item.id)) {
        throw new Error("Duplicate wallet ID in backup");
      }
      seen.add(item.id);

      if (
        typeof item.name !== "string" ||
        item.name.trim().length < 1 ||
        item.name.trim().length > 40
      ) {
        throw new Error("Invalid wallet name in backup");
      }

      validateBackupEnvelope(item.vault);
    }

    const db = await openDatabase();

    return new Promise((resolve, reject) => {
      let settled = false;
      const transaction = db.transaction(STORE_NAME, "readwrite");
      const objectStore = transaction.objectStore(STORE_NAME);
      const keysRequest = objectStore.getAllKeys();

      function fail(error) {
        if (settled) return;
        settled = true;
        try { transaction.abort(); } catch {}
        reject(error);
      }

      keysRequest.onerror = () => {
        fail(new Error("Unable to inspect existing wallets"));
      };

      keysRequest.onsuccess = () => {
        try {
          const existing = new Set(keysRequest.result);

          for (const item of backup.wallets) {
            const vaultKey = item.id === "legacy-default"
              ? LEGACY_KEY
              : walletKey(item.id);
            const nameKey = NAME_PREFIX + item.id;

            if (existing.has(vaultKey) || existing.has(nameKey)) {
              fail(new Error("Wallet ID conflict: " + item.id));
              return;
            }
          }

          for (const item of backup.wallets) {
            const vaultKey = item.id === "legacy-default"
              ? LEGACY_KEY
              : walletKey(item.id);

            objectStore.put(item.vault, vaultKey);
            objectStore.put(item.name.trim(), NAME_PREFIX + item.id);
          }
        } catch {
          fail(new Error("Unable to import wallet backup"));
        }
      };

      transaction.oncomplete = () => {
        if (settled) return;
        settled = true;
        resolve({
          imported: backup.wallets.length
        });
      };

      transaction.onerror = () => {
        if (settled) return;
        settled = true;
        reject(new Error("Wallet backup import failed"));
      };

      transaction.onabort = () => {
        if (settled) return;
        settled = true;
        reject(new Error("Wallet backup import was aborted"));
      };
    });
  }

  return Object.freeze({
    save,
    load,
    clear,
    saveAs,
    loadById,
    deleteById,
    list,
    rename,
    getName,
    exportAll,
    importAll
  });
}

module.exports = {
  createIndexedDBVaultStore
};
