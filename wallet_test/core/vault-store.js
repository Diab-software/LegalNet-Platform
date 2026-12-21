"use strict";

const STORAGE_KEY = "legalnet.wallet.vault.v1";

function validateEnvelope(vault) {
  if (
    !vault ||
    typeof vault !== "object" ||
    Array.isArray(vault) ||
    vault.version !== 1 ||
    vault.kdf !== "PBKDF2-SHA256" ||
    vault.iterations !== 600000 ||
    vault.cipher !== "AES-256-GCM" ||
    typeof vault.salt !== "string" ||
    typeof vault.iv !== "string" ||
    typeof vault.ciphertext !== "string"
  ) {
    throw new Error("Invalid encrypted vault");
  }

  return true;
}

function createVaultStore(storage) {
  if (
    !storage ||
    typeof storage.getItem !== "function" ||
    typeof storage.setItem !== "function" ||
    typeof storage.removeItem !== "function"
  ) {
    throw new Error("Invalid storage adapter");
  }

  function save(vault) {
    validateEnvelope(vault);

    const serialized = JSON.stringify(vault);

    storage.setItem(STORAGE_KEY, serialized);

    return true;
  }

  function load() {
    const serialized = storage.getItem(STORAGE_KEY);

    if (serialized === null) {
      return null;
    }

    if (typeof serialized !== "string") {
      throw new Error("Invalid stored data");
    }

    let vault;

    try {
      vault = JSON.parse(serialized);
    } catch {
      throw new Error("Stored vault is corrupted");
    }

    validateEnvelope(vault);

    return Object.freeze(vault);
  }

  function clear() {
    storage.removeItem(STORAGE_KEY);
    return true;
  }

  return Object.freeze({
    save,
    load,
    clear
  });
}

module.exports = {
  createVaultStore,
  validateEnvelope
};
