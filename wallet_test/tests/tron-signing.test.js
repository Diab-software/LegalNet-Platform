"use strict";

const assert = require("node:assert/strict");
const { TronWeb } = require("tronweb");

const { createWallet } = require("../core/wallet-service");
const { signVaultTransaction } = require("../core/wallet-signing");
const { ASSETS } = require("../core/transfer-policy");

(async () => {
  console.log("===== LOCAL TRON SIGNING TESTS =====");

  const password = "TRON-Signing-Test-2026!";
  const created = await createWallet(password, 2);

  const vault = created.vault;
  const sender = created.accounts[0].TRON.address;
  const recipient = created.accounts[1].TRON.address;

  const transfer = {
    network: "TRON",
    asset: "USDT",
    recipient,
    amount: "1"
  };

  const feeLimitSun = 100000000;

  // إنشاء معاملة اختبارية صحيحة باستخدام Protobuf المحلي
  const tron = new TronWeb({
    fullHost: "http://127.0.0.1:1"
  });

  const calldata = require("ethers").Interface
    ? new (require("ethers").Interface)([
        "function transfer(address,uint256)"
      ]).encodeFunctionData("transfer", [
        "0x" + TronWeb.address.toHex(recipient).slice(2),
        1000000n
      ]).slice(2)
    : null;

  assert.ok(calldata);

  const unsigned = {
    visible: true,
    raw_data: {
      contract: [{
        type: "TriggerSmartContract",
        parameter: {
          type_url: "type.googleapis.com/protocol.TriggerSmartContract",
          value: {
            owner_address: sender,
            contract_address: ASSETS.TRON.USDT.contract,
            data: calldata,
            call_value: 0
          }
        }
      }],
      ref_block_bytes: "0001",
      ref_block_hash: "0000000000000001",
      expiration: Date.now() + 120000,
      timestamp: Date.now(),
      fee_limit: feeLimitSun
    }
  };

  const txUtils = tron.utils.transaction;
  const protobuf = txUtils.txJsonToPb(unsigned);

  unsigned.raw_data_hex = txUtils.txPbToRawDataHex(protobuf);
  unsigned.txID = txUtils.txPbToTxID(protobuf).replace(/^0x/, "");

  const built = Object.freeze({
    network: "TRON",
    asset: "USDT",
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
    transfer,
    builtTransaction: built,
    feeQuote: { feeLimitSun }
  };

  // 1. توقيع محلي صحيح
  const signed = await signVaultTransaction(vault, password, options);

  assert.equal(signed.network, "TRON");
  assert.equal(signed.accountIndex, 0);
  assert.equal(signed.address, sender);
  assert.ok(Array.isArray(signed.signedTransaction.signature));
  assert.equal(signed.signedTransaction.signature.length, 1);

  console.log("1. Valid USDT transaction signed locally: PASS");

  // 2. التحقق من هوية الموقّع
  const recovered = tron.trx.ecRecover(signed.signedTransaction);

  assert.equal(recovered, sender);

  console.log("2. Signature recovers the correct sender: PASS");

  // 3. كلمة مرور خاطئة
  await assert.rejects(
    () => signVaultTransaction(vault, "Wrong-Password", options),
    /Unable to decrypt vault/
  );

  console.log("3. Wrong password rejected: PASS");

  // 4. عنوان حساب غير مطابق
  await assert.rejects(
    () => signVaultTransaction(vault, password, {
      ...options,
      expectedAddress: created.accounts[1].TRON.address
    }),
    /Selected TRON account does not match wallet/
  );

  console.log("4. Wrong account address rejected: PASS");

  // 5. تغيير المستلم في نية التحويل
  await assert.rejects(
    () => signVaultTransaction(vault, password, {
      ...options,
      transfer: {
        ...transfer,
        recipient: sender
      }
    }),
    /Built transaction does not match transfer intent/
  );

  console.log("5. Changed recipient intent rejected: PASS");

  // 6. تغيير المبلغ في نية التحويل
  await assert.rejects(
    () => signVaultTransaction(vault, password, {
      ...options,
      transfer: {
        ...transfer,
        amount: "2"
      }
    }),
    /Built transaction does not match transfer intent/
  );

  console.log("6. Changed amount intent rejected: PASS");

  // 7. التلاعب ببيانات العقد
  const altered = structuredClone(unsigned);
  altered.raw_data.contract[0].parameter.value.data =
    "a9059cbb" + "00".repeat(64);

  await assert.rejects(
    () => signVaultTransaction(vault, password, {
      ...options,
      builtTransaction: {
        ...built,
        transaction: altered
      }
    }),
    /TRC20 transaction data does not match intent/
  );

  console.log("7. Altered contract calldata rejected: PASS");

  // 8. عرض رسوم مختلف
  await assert.rejects(
    () => signVaultTransaction(vault, password, {
      ...options,
      feeQuote: { feeLimitSun: 50000000 }
    }),
    /رسوم TRON لا تطابق العرض المعتمد/
  );

  console.log("8. Incorrect fee quote rejected: PASS");

  // 9. التأكد من أن المعاملة الأصلية لم تتغير
  assert.equal(unsigned.signature, undefined);
  assert.equal(built.transaction.signature, undefined);

  console.log("9. Original unsigned transaction remains unchanged: PASS");

  console.log("==================================");
  console.log("ALL TRON SIGNING TESTS PASSED");

})().catch(error => {
  console.error("TEST FAILURE:", error);
  process.exitCode = 1;
});
