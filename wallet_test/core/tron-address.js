"use strict";

const { getAddress } = require("ethers");
const { TronWeb } = require("tronweb");

function tronAddressToEvm(address) {
  if (!TronWeb.isAddress(address)) {
    throw new Error("Invalid TRON address");
  }

  const hex = TronWeb.address.toHex(address);

  if (!/^41[0-9a-fA-F]{40}$/.test(hex)) {
    throw new Error("Invalid TRON hexadecimal address");
  }

  return getAddress("0x" + hex.slice(2));
}

module.exports = { tronAddressToEvm };
