"use strict";

const assert = require("node:assert/strict");
const { createWallet } = require("../core/wallet-service");
const { broadcastSignedTransaction } = require("../core/network-broadcast");

(async () => {
  const { vault, accounts } = await createWallet("Expiration-Test-2026!", 2);
  const sender = accounts[0].TRON.address;
  const recipient = accounts[1].TRON.address;

  const signed = {
    network: "TRON",
    address: sender,
    signedTransaction: {
      txID: "0".repeat(64),
      signature: ["0".repeat(130)],
      raw_data: {
        timestamp: Date.now() - 300000,
        expiration: Date.now() - 60000
      }
    }
  };

  await assert.rejects(
    () => broadcastSignedTransaction(signed, {
      network: "TRON",
      asset: "TRX",
      sender,
      recipient,
      amount: "1"
    }),
    /منتهية أو خارج الفترة الزمنية المسموحة/
  );

  console.log("Expired TRON transaction rejected before broadcast: PASS");
  console.log("No network broadcast performed.");
})().catch(error => {
  console.error("TEST FAILURE:", error);
  process.exitCode = 1;
});
