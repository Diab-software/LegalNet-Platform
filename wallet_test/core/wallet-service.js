"use strict";

const {
  createRecoveryPhrase,
  validatePhrase,
  deriveAccountSet
} = require("./wallet-core");

const {
  encryptVault,
  decryptVault
} = require("./vault-crypto");

const VAULT_FORMAT = "LEGALNET-WALLET";
const VAULT_VERSION = 1;

function validateCount(count) {
  if (
    !Number.isSafeInteger(count) ||
    count < 1 ||
    count > 100
  ) {
    throw new Error("Invalid account count");
  }
}

function validatePayload(payload) {
  if (
    !payload ||
    payload.format !== VAULT_FORMAT ||
    payload.version !== VAULT_VERSION
  ) {
    throw new Error("Unsupported wallet format");
  }

  validatePhrase(payload.recoveryPhrase);
  validateCount(payload.accountCount);
}

async function createWallet(password, accountCount = 1) {
  validateCount(accountCount);

  const recoveryPhrase = createRecoveryPhrase();
  const accounts = deriveAccountSet(
    recoveryPhrase,
    accountCount
  );

  const payload = {
    format: VAULT_FORMAT,
    version: VAULT_VERSION,
    recoveryPhrase,
    accountCount
  };

  const vault = await encryptVault(payload, password);

  return Object.freeze({
    recoveryPhrase,
    accounts,
    vault
  });
}

async function unlockWallet(vault, password) {
  const payload = await decryptVault(vault, password);
  validatePayload(payload);

  const accounts = deriveAccountSet(
    payload.recoveryPhrase,
    payload.accountCount
  );

  return Object.freeze({
    recoveryPhrase: payload.recoveryPhrase,
    accounts
  });
}

async function extendWallet(vault, password, newAccountCount) {
  const payload = await decryptVault(vault, password);
  validatePayload(payload);
  validateCount(newAccountCount);

  if (newAccountCount <= payload.accountCount) {
    throw new Error("New account count must be greater");
  }

  const accounts = deriveAccountSet(
    payload.recoveryPhrase,
    newAccountCount
  );

  const updatedPayload = {
    format: VAULT_FORMAT,
    version: VAULT_VERSION,
    recoveryPhrase: payload.recoveryPhrase,
    accountCount: newAccountCount
  };

  const updatedVault = await encryptVault(
    updatedPayload,
    password
  );

  return Object.freeze({
    accounts,
    accountCount: newAccountCount,
    vault: updatedVault
  });
}

module.exports = {
  createWallet,
  unlockWallet,
  extendWallet
};
