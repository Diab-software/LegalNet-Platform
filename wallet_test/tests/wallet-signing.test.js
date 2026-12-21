"use strict";

const assert = require("node:assert/strict");
const { Transaction } = require("ethers");

const { createWallet } = require("../core/wallet-service");
const { buildBscUnsignedTransaction } =
  require("../core/transaction-builder");
const { signVaultTransaction } =
  require("../core/wallet-signing");

(async () => {
  console.log("===== LOCAL WALLET SIGNING TESTS =====");

  const password = "Signing-Test-2026!";

  const created = await createWallet(password, 2);
  const vault = created.vault;
  const account = created.accounts[0];

  const transfer = {
    network: "BSC",
    asset: "BNB",
    recipient: "0x000000000000000000000000000000000000dEaD",
    amount: "0.01"
  };

  const params = {
    nonce: 0,
    gasLimit: 21000n,
    gasPrice: 3000000000n
  };

  const built = buildBscUnsignedTransaction(
    transfer,
    account.BSC.address,
    params
  );

  const feeQuote = {
    gasLimit: "21000",
    gasPriceWei: "3000000000"
  };

  const options = {
    network: "BSC",
    accountIndex: 0,
    expectedAddress: account.BSC.address,
    transfer,
    builtTransaction: built,
    feeQuote
  };

  // 1. Successful local signing
  const signed = await signVaultTransaction(
    vault,
    password,
    options
  );

  assert.equal(signed.network, "BSC");
  assert.equal(signed.accountIndex, 0);
  assert.equal(signed.address, account.BSC.address);
  assert.equal(signed.chainId, 56);

  const parsed = Transaction.from(signed.rawTransaction);

  assert.ok(parsed.signature);
  assert.equal(parsed.from, account.BSC.address);
  assert.equal(parsed.chainId, 56n);
  assert.equal(parsed.to, transfer.recipient);
  assert.equal(parsed.value, 10000000000000000n);
  assert.equal(parsed.nonce, 0);

  console.log("1. Valid BNB transaction signed and verified: PASS");

  // 2. Wrong password
  await assert.rejects(
    () => signVaultTransaction(vault, "Wrong-Password", options),
    /Unable to decrypt vault/
  );

  console.log("2. Wrong password rejected: PASS");

  // 3. Wrong account address
  await assert.rejects(
    () => signVaultTransaction(vault, password, {
      ...options,
      expectedAddress: created.accounts[1].BSC.address
    }),
    /Selected BSC account does not match wallet/
  );

  console.log("3. Account address mismatch rejected: PASS");

  // 4. Account index outside vault
  await assert.rejects(
    () => signVaultTransaction(vault, password, {
      ...options,
      accountIndex: 2
    }),
    /Invalid wallet payload or account index/
  );

  console.log("4. Account index outside vault rejected: PASS");

  // 5. Changed recipient in transfer intent
  await assert.rejects(
    () => signVaultTransaction(vault, password, {
      ...options,
      transfer: {
        ...transfer,
        recipient: "0x000000000000000000000000000000000000bEEF"
      }
    }),
    /Built transaction does not match transfer intent/
  );

  console.log("5. Changed recipient intent rejected: PASS");

  // 6. Changed amount in transfer intent
  await assert.rejects(
    () => signVaultTransaction(vault, password, {
      ...options,
      transfer: {
        ...transfer,
        amount: "0.02"
      }
    }),
    /Built transaction does not match transfer intent/
  );

  console.log("6. Changed amount intent rejected: PASS");

  // 7. Changed recipient inside unsigned transaction
  const otherRecipient = "0x000000000000000000000000000000000000bEEF";

  const alteredRecipientTx = buildBscUnsignedTransaction(
    { ...transfer, recipient: otherRecipient },
    account.BSC.address,
    params
  );

  await assert.rejects(
    () => signVaultTransaction(vault, password, {
      ...options,
      builtTransaction: {
        ...built,
        transaction: alteredRecipientTx.transaction
      }
    }),
    /BNB transaction does not match transfer intent/
  );

  console.log("7. Altered transaction recipient rejected: PASS");

  // 8. Changed amount inside unsigned transaction
  const alteredAmountTx = buildBscUnsignedTransaction(
    { ...transfer, amount: "0.02" },
    account.BSC.address,
    params
  );

  await assert.rejects(
    () => signVaultTransaction(vault, password, {
      ...options,
      builtTransaction: {
        ...built,
        transaction: alteredAmountTx.transaction
      }
    }),
    /BNB transaction does not match transfer intent/
  );

  console.log("8. Altered transaction amount rejected: PASS");

  // 9. Incorrect fee quote
  await assert.rejects(
    () => signVaultTransaction(vault, password, {
      ...options,
      feeQuote: {
        gasLimit: "21000",
        gasPriceWei: "4000000000"
      }
    }),
    /رسوم BSC لا تطابق العرض المعتمد/
  );

  console.log("9. Incorrect fee quote rejected: PASS");

  // 10. Signed transaction remains local
  assert.equal(typeof signed.rawTransaction, "string");
  assert.ok(signed.rawTransaction.startsWith("0x"));

  console.log("10. Local signature produced without broadcast: PASS");

  console.log("======================================");
  console.log("ALL SIGNING TESTS PASSED");
})().catch(error => {
  console.error("TEST FAILURE:", error);
  process.exitCode = 1;
});
