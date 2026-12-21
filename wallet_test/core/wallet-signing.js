"use strict";

const { tronAddressToEvm } = require("./tron-address");

const { HDKey } = require("@scure/bip32");
const { mnemonicToSeedSync } = require("@scure/bip39");
const {
  HDNodeWallet,
  Transaction,
  Interface,
  getAddress
} = require("ethers");
const { TronWeb } = require("tronweb");
const { decryptVault } = require("./vault-crypto");
const { ASSETS, prepareTransferIntent } = require("./transfer-policy");

const PATHS = Object.freeze({
  BSC: "m/44'/60'/0'/0",
  TRON: "m/44'/195'/0'/0"
});

const BSC_CHAIN_ID = 56;

const BSC_TOKEN_INTERFACE = new Interface([
  "function transfer(address to, uint256 amount) returns (bool)"
]);

const TRON_TOKEN_INTERFACE = new Interface([
  "function transfer(address to, uint256 amount) returns (bool)"
]);

function validateAccountIndex(index) {
  if (!Number.isSafeInteger(index) || index < 0 || index >= 100) {
    throw new Error("Invalid account index");
  }
}

function validateExpectedAddress(network, address) {
  if (typeof address !== "string" || !address.trim()) {
    throw new Error("Expected address is required");
  }

  if (network === "BSC") {
    try {
      return getAddress(address);
    } catch {
      throw new Error("Invalid expected BSC address");
    }
  }

  if (network === "TRON" && TronWeb.isAddress(address)) {
    return TronWeb.address.fromHex(TronWeb.address.toHex(address));
  }

  throw new Error("Invalid expected TRON address");
}

function validateBuiltMetadata(built, intent, sender) {
  if (!built || typeof built !== "object") {
    throw new Error("Built transaction is required");
  }

  if (
    built.network !== intent.network ||
    built.asset !== intent.asset ||
    built.sender !== sender ||
    built.recipient !== intent.recipient ||
    built.amount !== intent.amount ||
    built.amountBaseUnits !== intent.amountBaseUnits
  ) {
    throw new Error("Built transaction does not match transfer intent");
  }
}

function validateBscTransaction(built, intent, sender) {
  if (typeof built.transaction !== "string") {
    throw new Error("Invalid unsigned BSC transaction");
  }

  let tx;

  try {
    tx = Transaction.from(built.transaction);
  } catch {
    throw new Error("Cannot parse unsigned BSC transaction");
  }

  if (
    tx.chainId !== BigInt(BSC_CHAIN_ID) ||
    tx.from !== null ||
    tx.signature !== null ||
    tx.nonce === undefined ||
    tx.gasLimit <= 0n
  ) {
    throw new Error("Invalid or already signed BSC transaction");
  }

  if (intent.asset === "BNB") {
    if (
      tx.to !== intent.recipient ||
      tx.value !== BigInt(intent.amountBaseUnits) ||
      tx.data !== "0x"
    ) {
      throw new Error("BNB transaction does not match transfer intent");
    }
  } else {
    const expectedContract = getAddress(ASSETS.BSC.BSC_USD.contract);

    if (tx.to !== expectedContract || tx.value !== 0n) {
      throw new Error("Unexpected BSC token contract or value");
    }

    let decoded;

    try {
      decoded = BSC_TOKEN_INTERFACE.decodeFunctionData(
        "transfer",
        tx.data
      );
    } catch {
      throw new Error("Invalid BSC token transfer data");
    }

    if (
      getAddress(decoded[0]) !== intent.recipient ||
      decoded[1] !== BigInt(intent.amountBaseUnits)
    ) {
      throw new Error("BSC token transfer does not match intent");
    }
  }

  return tx;
}

function normalizeTronAddress(address) {
  if (typeof address !== "string" || !TronWeb.isAddress(address)) {
    throw new Error("Invalid TRON transaction address");
  }

  return TronWeb.address.fromHex(TronWeb.address.toHex(address));
}

function validateTronTransaction(built, intent, sender) {
  const tx = built.transaction;

  if (
    !tx ||
    typeof tx !== "object" ||
    !tx.raw_data ||
    !Array.isArray(tx.raw_data.contract) ||
    tx.raw_data.contract.length !== 1 ||
    (Array.isArray(tx.signature) && tx.signature.length > 0)
  ) {
    throw new Error("Invalid or already signed TRON transaction");
  }

  if (
    !/^[0-9a-f]{64}$/i.test(tx.txID || "") ||
    !/^[0-9a-f]+$/i.test(tx.raw_data_hex || "")
  ) {
    throw new Error("Invalid TRON transaction serialization");
  }

  const contract = tx.raw_data.contract[0];
  const value = contract.parameter?.value;

  if (!value || normalizeTronAddress(value.owner_address) !== sender) {
    throw new Error("TRON transaction owner mismatch");
  }

  if (intent.asset === "TRX") {
    if (
      contract.type !== "TransferContract" ||
      normalizeTronAddress(value.to_address) !== intent.recipient ||
      !Number.isSafeInteger(value.amount) ||
      BigInt(value.amount) !== BigInt(intent.amountBaseUnits)
    ) {
      throw new Error("TRX transaction does not match transfer intent");
    }
  } else {
    if (
      contract.type !== "TriggerSmartContract" ||
      normalizeTronAddress(value.contract_address) !==
        normalizeTronAddress(ASSETS.TRON.USDT.contract) ||
      BigInt(value.call_value || 0) !== 0n ||
      value.call_token_value ||
      value.token_id
    ) {
      throw new Error("Invalid TRC20 transaction contract");
    }

    const expectedData = TRON_TOKEN_INTERFACE.encodeFunctionData(
      "transfer",
      [tronAddressToEvm(intent.recipient), BigInt(intent.amountBaseUnits)]
    ).slice(2).toLowerCase();

    if (
      typeof value.data !== "string" ||
      value.data.toLowerCase() !== expectedData
    ) {
      throw new Error("TRC20 transaction data does not match intent");
    }

    if (
      !Number.isSafeInteger(tx.raw_data.fee_limit) ||
      tx.raw_data.fee_limit <= 0 ||
      tx.raw_data.fee_limit > 100000000
    ) {
      throw new Error("Invalid TRC20 transaction fee limit");
    }
  }

  return tx;
}

async function signVaultTransaction(vault, password, options) {
  if (!vault || typeof vault !== "object") {
    throw new Error("Invalid vault");
  }

  if (typeof password !== "string" || !password) {
    throw new Error("Password is required");
  }

  if (!options || typeof options !== "object") {
    throw new Error("Signing options are required");
  }

  const {
    network,
    accountIndex,
    expectedAddress,
    transfer,
    builtTransaction,
    feeQuote
  } = options;

  if (network !== "BSC" && network !== "TRON") {
    throw new Error("Unsupported network");
  }

  validateAccountIndex(accountIndex);

  const expected = validateExpectedAddress(network, expectedAddress);

  if (!transfer || transfer.network !== network) {
    throw new Error("Transfer intent is required");
  }

  const intent = prepareTransferIntent(transfer);

  if (intent.network !== network) {
    throw new Error("Transfer network mismatch");
  }

  const payload = await decryptVault(vault, password);

  if (
    !payload ||
    payload.format !== "LEGALNET-WALLET" ||
    payload.version !== 1 ||
    typeof payload.recoveryPhrase !== "string" ||
    !Number.isSafeInteger(payload.accountCount) ||
    accountIndex >= payload.accountCount
  ) {
    throw new Error("Invalid wallet payload or account index");
  }

  const path = `${PATHS[network]}/${accountIndex}`;

  if (network === "BSC") {
    const wallet = HDNodeWallet.fromPhrase(
      payload.recoveryPhrase,
      "",
      path
    );

    if (getAddress(wallet.address) !== expected) {
      throw new Error("Selected BSC account does not match wallet");
    }

    validateBuiltMetadata(builtTransaction, intent, expected);

    const tx = validateBscTransaction(
      builtTransaction,
      intent,
      expected
    );

    if (
      !feeQuote ||
      BigInt(feeQuote.gasLimit) !== tx.gasLimit ||
      BigInt(feeQuote.gasPriceWei) !== tx.gasPrice
    ) {
      throw new Error("رسوم BSC لا تطابق العرض المعتمد");
    }

    const rawTransaction = await wallet.signTransaction(tx);

    return Object.freeze({
      network,
      accountIndex,
      address: wallet.address,
      chainId: BSC_CHAIN_ID,
      rawTransaction
    });
  }

  const seed = mnemonicToSeedSync(payload.recoveryPhrase);
  const root = HDKey.fromMasterSeed(seed);
  let child;
  let privateKey;

  try {
    child = root.derive(path);

    if (!child.privateKey) {
      throw new Error("TRON key derivation failed");
    }

    privateKey = Array.from(child.privateKey)
      .map(byte => byte.toString(16).padStart(2, "0"))
      .join("");

    const address = TronWeb.address.fromPrivateKey(privateKey);

    if (!address || address !== expected) {
      throw new Error("Selected TRON account does not match wallet");
    }

    validateBuiltMetadata(builtTransaction, intent, expected);

    const tx = validateTronTransaction(
      builtTransaction,
      intent,
      expected
    );

    if (intent.asset === "USDT") {
      if (
        !feeQuote ||
        !Number.isSafeInteger(feeQuote.feeLimitSun) ||
        feeQuote.feeLimitSun !== tx.raw_data.fee_limit ||
        feeQuote.feeLimitSun <= 0 ||
        feeQuote.feeLimitSun > 100000000
      ) {
        throw new Error("رسوم TRON لا تطابق العرض المعتمد");
      }
    }

    const tron = new TronWeb({
      fullHost: "https://api.trongrid.io"
    });

    const signedTransaction = await tron.trx.sign(
      tx,
      privateKey
    );

    if (
      !Array.isArray(signedTransaction.signature) ||
      signedTransaction.signature.length === 0
    ) {
      throw new Error("TRON signing failed");
    }

    return Object.freeze({
      network,
      accountIndex,
      address,
      signedTransaction
    });
  } finally {
    seed.fill(0);

    if (root.privateKey) root.privateKey.fill(0);
    if (root.chainCode) root.chainCode.fill(0);
    if (child?.privateKey) child.privateKey.fill(0);

    privateKey = null;
  }
}


async function signWalletLinkMessage(vault, password, options) {
  if (!vault || typeof vault !== "object") {
    throw new Error("Invalid vault");
  }

  if (typeof password !== "string" || !password) {
    throw new Error("Password is required");
  }

  if (!options || typeof options !== "object") {
    throw new Error("Signing options are required");
  }

  const { network, accountIndex, expectedAddress, message } = options;

  if (network !== "BSC" && network !== "TRON") {
    throw new Error("Unsupported network");
  }

  validateAccountIndex(accountIndex);

  if (
    typeof message !== "string" ||
    message.length < 1 ||
    message.length > 2048
  ) {
    throw new Error("Invalid ownership verification message");
  }

  const expected = validateExpectedAddress(network, expectedAddress);
  const payload = await decryptVault(vault, password);

  if (
    !payload ||
    payload.format !== "LEGALNET-WALLET" ||
    payload.version !== 1 ||
    typeof payload.recoveryPhrase !== "string" ||
    !Number.isSafeInteger(payload.accountCount) ||
    accountIndex >= payload.accountCount
  ) {
    throw new Error("Invalid wallet payload or account index");
  }

  const path = `${PATHS[network]}/${accountIndex}`;

  if (network === "BSC") {
    const wallet = HDNodeWallet.fromPhrase(
      payload.recoveryPhrase,
      "",
      path
    );

    if (getAddress(wallet.address) !== expected) {
      throw new Error("Selected BSC account does not match wallet");
    }

    const signature = await wallet.signMessage(message);

    return Object.freeze({
      network,
      accountIndex,
      address: wallet.address,
      signature
    });
  }

  const seed = mnemonicToSeedSync(payload.recoveryPhrase);
  const root = HDKey.fromMasterSeed(seed);
  let child;
  let privateKey;

  try {
    child = root.derive(path);

    if (!child.privateKey) {
      throw new Error("TRON key derivation failed");
    }

    privateKey = Array.from(child.privateKey)
      .map(byte => byte.toString(16).padStart(2, "0"))
      .join("");

    const address = TronWeb.address.fromPrivateKey(privateKey);

    if (!address || address !== expected) {
      throw new Error("Selected TRON account does not match wallet");
    }

    const tron = new TronWeb({
      fullHost: "https://api.trongrid.io"
    });

    const signature = await tron.trx.signMessageV2(
      message,
      privateKey
    );

    if (
      typeof signature !== "string" ||
      !/^0x[a-fA-F0-9]{130}$/i.test(signature)
    ) {
      throw new Error("TRON message signing failed");
    }

    return Object.freeze({
      network,
      accountIndex,
      address,
      signature
    });
  } finally {
    seed.fill(0);
    if (root.privateKey) root.privateKey.fill(0);
    if (root.chainCode) root.chainCode.fill(0);
    if (child?.privateKey) child.privateKey.fill(0);
    privateKey = null;
  }
}


module.exports = {
  signVaultTransaction,
  signWalletLinkMessage
};
