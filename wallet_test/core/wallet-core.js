"use strict";

const {
  generateMnemonic,
  validateMnemonic,
  mnemonicToSeedSync
} = require("@scure/bip39");

const { wordlist } =
  require("@scure/bip39/wordlists/english.js");

const { HDKey } = require("@scure/bip32");
const { HDNodeWallet } = require("ethers");
const { TronWeb } = require("tronweb");

const NETWORKS = Object.freeze({
  BSC: "m/44'/60'/0'/0",
  TRON: "m/44'/195'/0'/0"
});

function validatePhrase(phrase) {
  if (
    typeof phrase !== "string" ||
    !validateMnemonic(phrase, wordlist)
  ) {
    throw new Error("Invalid recovery phrase");
  }

  return true;
}

function validateIndex(index) {
  if (
    !Number.isSafeInteger(index) ||
    index < 0 ||
    index >= 0x80000000
  ) {
    throw new Error("Invalid account index");
  }
}

function createRecoveryPhrase() {
  return generateMnemonic(wordlist, 256);
}

function derivePublicAccounts(phrase, index = 0) {
  validatePhrase(phrase);
  validateIndex(index);

  const seed = mnemonicToSeedSync(phrase);
  const root = HDKey.fromMasterSeed(seed);

  try {
    const bscPath = `${NETWORKS.BSC}/${index}`;
    const tronPath = `${NETWORKS.TRON}/${index}`;

    const bscWallet = HDNodeWallet.fromPhrase(
      phrase,
      "",
      bscPath
    );

    const tronNode = root.derive(tronPath);

    if (!tronNode.privateKey) {
      throw new Error("TRON derivation failed");
    }

    const tronPrivateKey = Array.from(tronNode.privateKey)
      .map(byte => byte.toString(16).padStart(2, "0"))
      .join("");

    const tronAddress =
      TronWeb.address.fromPrivateKey(tronPrivateKey);

    if (!tronAddress || !TronWeb.isAddress(tronAddress)) {
      throw new Error("Invalid TRON address");
    }

    return Object.freeze({
      index,
      BSC: Object.freeze({
        address: bscWallet.address,
        path: bscPath
      }),
      TRON: Object.freeze({
        address: tronAddress,
        path: tronPath
      })
    });
  } finally {
    seed.fill(0);

    if (root.privateKey) {
      root.privateKey.fill(0);
    }

    if (root.chainCode) {
      root.chainCode.fill(0);
    }
  }
}

function deriveAccountSet(phrase, count = 3) {
  if (
    !Number.isSafeInteger(count) ||
    count < 1 ||
    count > 100
  ) {
    throw new Error("Invalid account count");
  }

  const accounts = [];

  for (let index = 0; index < count; index++) {
    accounts.push(derivePublicAccounts(phrase, index));
  }

  return Object.freeze(accounts);
}

module.exports = {
  createRecoveryPhrase,
  validatePhrase,
  derivePublicAccounts,
  deriveAccountSet
};
