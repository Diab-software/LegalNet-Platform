"use strict";

const assert = require("node:assert/strict");
const { TronWeb } = require("tronweb");
const { createWallet } = require("../core/wallet-service");
const { signVaultTransaction } = require("../core/wallet-signing");

(async () => {
  console.log("===== TRON NATIVE SIGNING TESTS =====");

  const password = "TRX-Native-Test-2026!";
  const created = await createWallet(password, 2);
  const vault = created.vault;
  const sender = created.accounts[0].TRON.address;
  const recipient = created.accounts[1].TRON.address;

  const tron = new TronWeb({ fullHost: "http://127.0.0.1:1" });
  const txUtils = tron.utils.transaction;

  const unsigned = {
    visible: true,
    raw_data: {
      contract: [{
        type: "TransferContract",
        parameter: {
          type_url: "type.googleapis.com/protocol.TransferContract",
          value: {
            owner_address: sender,
            to_address: recipient,
            amount: 1000000
          }
        }
      }],
      ref_block_bytes: "0001",
      ref_block_hash: "0000000000000001",
      expiration: Date.now() + 120000,
      timestamp: Date.now()
    }
  };

  const protobuf = txUtils.txJsonToPb(unsigned);
  unsigned.raw_data_hex = txUtils.txPbToRawDataHex(protobuf);
  unsigned.txID = txUtils.txPbToTxID(protobuf).replace(/^0x/, "");

  const built = Object.freeze({
    network: "TRON",
    asset: "TRX",
    sender,
    recipient,
    amount: "1",
    amountBaseUnits: "1000000",
    transaction: unsigned
  });

  const options = {
    network: "TRON",
    accountIndex: 0,
    expectedAddress: sender,
    transfer: {
      network: "TRON",
      asset: "TRX",
      recipient,
      amount: "1"
    },
    builtTransaction: built
  };

  const signed = await signVaultTransaction(vault, password, options);
  assert.equal(signed.address, sender);
  assert.equal(
    tron.trx.ecRecover(signed.signedTransaction),
    sender
  );
  console.log("1. Valid TRX signing and recovery: PASS");

  const badTxId = structuredClone(unsigned);
  badTxId.txID = "0".repeat(64);

  await assert.rejects(() =>
    signVaultTransaction(vault, password, {
      ...options,
      builtTransaction: { ...built, transaction: badTxId }
    })
  );
  console.log("2. Tampered txID rejected: PASS");

  const badRaw = structuredClone(unsigned);
  badRaw.raw_data_hex = "00".repeat(32);

  await assert.rejects(() =>
    signVaultTransaction(vault, password, {
      ...options,
      builtTransaction: { ...built, transaction: badRaw }
    })
  );
  console.log("3. Tampered raw_data_hex rejected: PASS");

  const preSigned = structuredClone(unsigned);
  preSigned.signature = ["00".repeat(65)];

  await assert.rejects(() =>
    signVaultTransaction(vault, password, {
      ...options,
      builtTransaction: { ...built, transaction: preSigned }
    })
  );
  console.log("4. Pre-signed transaction rejected: PASS");

  console.log("ALL TRON NATIVE SIGNING TESTS PASSED");
})().catch(error => {
  console.error("TEST FAILURE:", error);
  process.exitCode = 1;
});
