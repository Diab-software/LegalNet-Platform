"use strict";

const { getAddress, parseUnits } = require("ethers");
const { TronWeb } = require("tronweb");

const ASSETS = Object.freeze({
  BSC: Object.freeze({
    BNB: Object.freeze({
      decimals: 18,
      type: "native"
    }),
    BSC_USD: Object.freeze({
      decimals: 18,
      type: "token",
      contract: "0x55d398326f99059fF775485246999027B3197955"
    })
  }),

  TRON: Object.freeze({
    TRX: Object.freeze({
      decimals: 6,
      type: "native"
    }),
    USDT: Object.freeze({
      decimals: 6,
      type: "token",
      contract: "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
    })
  })
});

function prepareTransferIntent(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("Invalid transfer request");
  }

  const { network, asset, recipient, amount } = input;

  if (!Object.hasOwn(ASSETS, network)) {
    throw new Error("Unsupported network");
  }

  const assetConfig = ASSETS[network][asset];

  if (!assetConfig) {
    throw new Error("Unsupported asset for selected network");
  }

  if (typeof recipient !== "string" || !recipient.trim()) {
    throw new Error("Recipient is required");
  }

  let normalizedRecipient;

  if (network === "BSC") {
    try {
      normalizedRecipient = getAddress(recipient.trim());
    } catch {
      throw new Error("Invalid BSC recipient address");
    }
  } else {
    if (!TronWeb.isAddress(recipient.trim())) {
      throw new Error("Invalid TRON recipient address");
    }

    normalizedRecipient = TronWeb.address.fromHex(
      TronWeb.address.toHex(recipient.trim())
    );
  }

  if (
    typeof amount !== "string" ||
    !/^(?:0|[1-9]\d*)(?:\.\d+)?$/.test(amount)
  ) {
    throw new Error("Amount must be a positive decimal string");
  }

  let amountBaseUnits;

  try {
    amountBaseUnits = parseUnits(amount, assetConfig.decimals);
  } catch {
    throw new Error("Amount has too many decimal places or is invalid");
  }

  if (amountBaseUnits <= 0n) {
    throw new Error("Amount must be greater than zero");
  }

  return Object.freeze({
    network,
    asset,
    recipient: normalizedRecipient,
    amount,
    amountBaseUnits: amountBaseUnits.toString(),
    decimals: assetConfig.decimals,
    type: assetConfig.type,
    contract: assetConfig.contract || null
  });
}

module.exports = {
  ASSETS,
  prepareTransferIntent
};
