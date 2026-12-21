"use strict";

const {
  Transaction,
  Interface,
  getAddress,
  parseUnits,
  keccak256
} = require("ethers");

const { TronWeb } = require("tronweb");

const BSC_RPC = "https://bsc-dataseed.bnbchain.org";
const TRON_API = "https://api.trongrid.io";
const TIMEOUT_MS = 15000;

const TOKEN_INTERFACE = new Interface([
  "function transfer(address to, uint256 amount) returns (bool)"
]);

const ASSETS = Object.freeze({
  BNB: { network: "BSC", decimals: 18 },
  BSC_USD: {
    network: "BSC",
    decimals: 18,
    contract: "0x55d398326f99059fF775485246999027B3197955"
  },
  TRX: { network: "TRON", decimals: 6 },
  USDT: {
    network: "TRON",
    decimals: 6,
    contract: "TR7NHqjeKQxGTCi8q8ZY4pF8L8otSzgjLj6t"
  }
});

async function fetchJson(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);

  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal
    });

    if (!response.ok) {
      throw new Error(`Network HTTP ${response.status}`);
    }

    return await response.json();
  } catch (error) {
    if (controller.signal.aborted) {
      throw new Error("انتهت مهلة الاتصال. حالة البث غير مؤكدة؛ لا تعاود الإرسال قبل التحقق من الشبكة.");
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

async function bscRpc(method, params) {
  const data = await fetchJson(BSC_RPC, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 731,
      method,
      params
    })
  });

  if (
    !data ||
    data.jsonrpc !== "2.0" ||
    data.id !== 731 ||
    data.error ||
    typeof data.result !== "string"
  ) {
    throw new Error(`BSC RPC rejected: ${method}`);
  }

  return data.result;
}

function validateExpected(expected) {
  if (!expected || typeof expected !== "object") {
    throw new Error("بيانات التحويل المعتمدة غير موجودة.");
  }

  const asset = ASSETS[expected.asset];

  if (
    !asset ||
    asset.network !== expected.network ||
    typeof expected.sender !== "string" ||
    typeof expected.recipient !== "string" ||
    typeof expected.amount !== "string" ||
    !expected.amount.trim()
  ) {
    throw new Error("بيانات التحويل غير صالحة.");
  }

  return {
    ...expected,
    assetInfo: asset,
    amountBaseUnits: parseUnits(expected.amount, asset.decimals)
  };
}

function validateBsc(signed, expected) {
  if (
    signed.network !== "BSC" ||
    signed.chainId !== 56 ||
    typeof signed.rawTransaction !== "string"
  ) {
    throw new Error("معاملة BSC غير صالحة.");
  }

  const tx = Transaction.from(signed.rawTransaction);

  if (
    tx.chainId !== 56n ||
    !tx.signature ||
    !tx.from ||
    getAddress(tx.from) !== getAddress(expected.sender)
  ) {
    throw new Error("توقيع BSC لا يطابق عنوان المرسل.");
  }

  if (expected.asset === "BNB") {
    if (
      tx.to !== getAddress(expected.recipient) ||
      tx.value !== expected.amountBaseUnits ||
      tx.data !== "0x"
    ) {
      throw new Error("تفاصيل تحويل BNB لا تطابق المعاملة المعتمدة.");
    }
  } else {
    if (
      tx.to !== getAddress(expected.assetInfo.contract) ||
      tx.value !== 0n
    ) {
      throw new Error("عقد BSC غير مطابق.");
    }

    const decoded = TOKEN_INTERFACE.decodeFunctionData(
      "transfer",
      tx.data
    );

    const canonical = TOKEN_INTERFACE.encodeFunctionData("transfer", [
      getAddress(expected.recipient),
      expected.amountBaseUnits
    ]);

    if (
      tx.data.toLowerCase() !== canonical.toLowerCase() ||
      getAddress(decoded[0]) !== getAddress(expected.recipient) ||
      decoded[1] !== expected.amountBaseUnits
    ) {
      throw new Error("بيانات تحويل الرمز غير مطابقة.");
    }
  }

  return tx;
}

function normalizeTron(address) {
  if (!TronWeb.isAddress(address)) {
    throw new Error("عنوان TRON غير صالح.");
  }

  return TronWeb.address.fromHex(TronWeb.address.toHex(address));
}

async function verifyTronRawData(tx) {
  if (
    typeof tx.raw_data_hex !== "string" ||
    !/^(?:[0-9a-f]{2})+$/i.test(tx.raw_data_hex)
  ) {
    throw new Error("بيانات TRON الخام غير صالحة.");
  }

  if (!globalThis.crypto?.subtle) {
    throw new Error("ميزة التحقق الآمن من المعاملة غير متاحة في المتصفح.");
  }

  const bytes = new Uint8Array(
    tx.raw_data_hex.match(/.{2}/g).map(byte => parseInt(byte, 16))
  );

  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);

  const calculated = Array.from(new Uint8Array(digest))
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");

  if (calculated.toLowerCase() !== tx.txID.toLowerCase()) {
    throw new Error("معرّف معاملة TRON لا يطابق بياناتها الخام.");
  }
}

async function validateTron(signed, expected) {
  if (
    signed.network !== "TRON" ||
    !signed.signedTransaction
  ) {
    throw new Error("معاملة TRON غير صالحة.");
  }

  const tx = signed.signedTransaction;

  const now = Date.now();
  const raw = tx.raw_data;

  if (
    !raw ||
    !Number.isSafeInteger(raw.timestamp) ||
    !Number.isSafeInteger(raw.expiration) ||
    raw.timestamp > now + 30000 ||
    raw.timestamp < now - 120000 ||
    raw.expiration <= now ||
    raw.expiration <= raw.timestamp ||
    raw.expiration > now + 180000
  ) {
    throw new Error("معاملة TRON منتهية أو خارج الفترة الزمنية المسموحة.");
  }

  if (
    !/^[0-9a-f]{64}$/i.test(tx.txID || "") ||
    !Array.isArray(tx.signature) ||
    tx.signature.length !== 1 ||
    !tx.raw_data ||
    !Array.isArray(tx.raw_data.contract) ||
    tx.raw_data.contract.length !== 1
  ) {
    throw new Error("بنية معاملة TRON أو توقيعها غير صالح.");
  }

  await verifyTronRawData(tx);

  const tron = new TronWeb({ fullHost: TRON_API });
  const recovered = tron.trx.ecRecover(tx);

  if (normalizeTron(recovered) !== normalizeTron(expected.sender)) {
    throw new Error("توقيع TRON لا يعود إلى عنوان المرسل المعتمد.");
  }

  const contract = tx.raw_data.contract[0];
  const value = contract.parameter?.value;

  if (!value || normalizeTron(value.owner_address) !== normalizeTron(expected.sender)) {
    throw new Error("مالك معاملة TRON غير مطابق.");
  }

  if (expected.asset === "TRX") {
    if (
      contract.type !== "TransferContract" ||
      normalizeTron(value.to_address) !== normalizeTron(expected.recipient) ||
      !Number.isSafeInteger(value.amount) ||
      BigInt(value.amount) !== expected.amountBaseUnits
    ) {
      throw new Error("تفاصيل تحويل TRX لا تطابق المعاملة المعتمدة.");
    }
  } else {
    const contractAddress = normalizeTron(value.contract_address);
    const expectedContract = normalizeTron(expected.assetInfo.contract);

    const recipientHex = TronWeb.address.toHex(expected.recipient);
    const recipientEth = getAddress("0x" + recipientHex.slice(2));

    const canonical = TOKEN_INTERFACE.encodeFunctionData("transfer", [
      recipientEth,
      expected.amountBaseUnits
    ]).slice(2).toLowerCase();

    if (
      contract.type !== "TriggerSmartContract" ||
      contractAddress !== expectedContract ||
      BigInt(value.call_value || 0) !== 0n ||
      value.call_token_value ||
      value.token_id ||
      typeof value.data !== "string" ||
      value.data.toLowerCase() !== canonical ||
      !Number.isSafeInteger(tx.raw_data.fee_limit) ||
      tx.raw_data.fee_limit <= 0 ||
      tx.raw_data.fee_limit > 100000000
    ) {
      throw new Error("تفاصيل تحويل USDT TRC20 لا تطابق المعاملة المعتمدة.");
    }
  }

  return tx;
}

async function verifyTronMainnet() {
  const data = await fetchJson(`${TRON_API}/jsonrpc`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      method: "net_version",
      params: [],
      id: 731
    })
  });

  if (
    !data ||
    data.jsonrpc !== "2.0" ||
    data.id !== 731 ||
    data.error ||
    typeof data.result !== "string" ||
    data.result.toLowerCase() !== "0x2b6653dc"
  ) {
    throw new Error("اتصال TRON ليس على Mainnet المطلوبة.");
  }
}

async function broadcastSignedTransaction(signed, expected) {
  const intent = validateExpected(expected);

  if (
    signed.address == null ||
    (
      intent.network === "BSC"
        ? getAddress(signed.address) !== getAddress(intent.sender)
        : normalizeTron(signed.address) !== normalizeTron(intent.sender)
    )
  ) {
    throw new Error("عنوان المحفظة الموقّعة لا يطابق الحساب المحدد.");
  }

  if (intent.network === "BSC") {
    const tx = validateBsc(signed, intent);

    if (
      !expected.feeQuote ||
      BigInt(expected.feeQuote.gasLimit) !== tx.gasLimit ||
      BigInt(expected.feeQuote.gasPriceWei) !== tx.gasPrice
    ) {
      throw new Error("رسوم BSC لا تطابق العرض المعتمد.");
    }

    const chainId = await bscRpc("eth_chainId", []);

    if (BigInt(chainId) !== 56n) {
      throw new Error("اتصال BSC ليس على الشبكة الرئيسية المطلوبة.");
    }

    const expectedHash = keccak256(signed.rawTransaction);
    const returnedHash = await bscRpc("eth_sendRawTransaction", [
      signed.rawTransaction
    ]);

    if (
      !/^0x[0-9a-f]{64}$/i.test(returnedHash) ||
      returnedHash.toLowerCase() !== expectedHash.toLowerCase()
    ) {
      throw new Error("لم يتطابق معرّف معاملة BSC مع المعاملة المرسلة.");
    }

    return Object.freeze({
      network: "BSC",
      txid: returnedHash,
      status: "broadcast_submitted"
    });
  }

  const tx = await validateTron(signed, intent);

  if (intent.asset === "USDT") {
    if (
      !expected.feeQuote ||
      !Number.isSafeInteger(expected.feeQuote.feeLimitSun) ||
      expected.feeQuote.feeLimitSun !== tx.raw_data.fee_limit ||
      expected.feeQuote.feeLimitSun <= 0 ||
      expected.feeQuote.feeLimitSun > 100000000
    ) {
      throw new Error("رسوم TRON لا تطابق العرض المعتمد.");
    }
  }

  await verifyTronMainnet();

  const tron = new TronWeb({ fullHost: TRON_API });

  const result = await tron.trx.sendRawTransaction(tx);

  if (
    !result ||
    result.result !== true ||
    (result.txid && result.txid.toLowerCase() !== tx.txID.toLowerCase())
  ) {
    throw new Error("شبكة TRON لم تؤكد قبول المعاملة. تحقق من حالة المعاملة قبل أي محاولة أخرى.");
  }

  return Object.freeze({
    network: "TRON",
    txid: tx.txID,
    status: "broadcast_submitted"
  });
}

module.exports = {
  broadcastSignedTransaction,
  verifyTronMainnet
};
