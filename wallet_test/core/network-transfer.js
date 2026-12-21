"use strict";

const { getAddress } = require("ethers");
const { TronWeb } = require("tronweb");
const { ASSETS, prepareTransferIntent } = require("./transfer-policy");
const {
  buildBscUnsignedTransaction,
  buildTronUnsignedTransaction
} = require("./transaction-builder");

const BSC_RPC = "https://bsc-dataseed.bnbchain.org";
const TRON_API = "https://api.trongrid.io";
const TIMEOUT_MS = 15000;

function quantity(value, label) {
  if (typeof value !== "string" || !/^0x[0-9a-f]+$/i.test(value)) {
    throw new Error(`Invalid ${label} returned by network`);
  }
  return BigInt(value);
}

async function fetchJson(url, options = {}, timeoutMs = TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    return await response.json();
  } catch (error) {
    if (controller.signal.aborted) {
      throw new Error("Network request timed out");
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

async function bscRpc(method, params = []) {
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
    data.result === undefined
  ) {
    throw new Error(`BSC RPC failed: ${method}`);
  }

  return data.result;
}

async function prepareBscTransfer(input, senderAddress) {
  const intent = prepareTransferIntent(input);
  if (intent.network !== "BSC") {
    throw new Error("BSC transfer intent required");
  }

  const sender = getAddress(senderAddress);

  if (sender === intent.recipient) {
    throw new Error("Cannot transfer to the same BSC address");
  }

  const chainId = quantity(
    await bscRpc("eth_chainId"),
    "BSC chain ID"
  );

  if (chainId !== 56n) {
    throw new Error("Connected RPC is not BSC mainnet");
  }

  const asset = ASSETS.BSC[intent.asset];
  const nonceRaw = await bscRpc(
    "eth_getTransactionCount",
    [sender, "pending"]
  );

  const nonceBig = quantity(nonceRaw, "transaction nonce");

  if (nonceBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new Error("BSC nonce exceeds safe integer range");
  }

  let to;
  let value;
  let data = "0x";

  if (asset.type === "native") {
    to = intent.recipient;
    value = `0x${BigInt(intent.amountBaseUnits).toString(16)}`;
  } else {
    to = asset.contract;
    value = "0x0";

    const recipientWord = intent.recipient.slice(2).toLowerCase().padStart(64, "0");
    const amountWord = BigInt(intent.amountBaseUnits).toString(16).padStart(64, "0");
    data = `0xa9059cbb${recipientWord}${amountWord}`;
  }

  const call = { from: sender, to, value, data };

  const [gasRaw, gasPriceRaw] = await Promise.all([
    bscRpc("eth_estimateGas", [call]),
    bscRpc("eth_gasPrice")
  ]);

  const estimatedGas = quantity(gasRaw, "gas estimate");
  const gasPrice = quantity(gasPriceRaw, "gas price");

  if (estimatedGas <= 0n || gasPrice <= 0n) {
    throw new Error("BSC returned invalid gas parameters");
  }

  const gasLimit = (estimatedGas * 120n + 99n) / 100n;

  if (gasLimit > 1000000n) {
    throw new Error("BSC gas estimate exceeds safety limit");
  }

  const nativeBalance = quantity(
    await bscRpc("eth_getBalance", [sender, "latest"]),
    "BNB balance"
  );

  const maximumGasCost = gasLimit * gasPrice;
  const transferValue = asset.type === "native"
    ? BigInt(intent.amountBaseUnits)
    : 0n;

  if (nativeBalance < transferValue + maximumGasCost) {
    throw new Error("Insufficient BNB for transfer amount and network fee");
  }

  let tokenBalance = null;

  if (asset.type === "token") {
    const balanceCall = "0x70a08231" +
      sender.slice(2).toLowerCase().padStart(64, "0");

    const rawTokenBalance = await bscRpc("eth_call", [
      { to: asset.contract, data: balanceCall },
      "latest"
    ]);

    tokenBalance = quantity(rawTokenBalance, "BSC token balance");

    if (tokenBalance < BigInt(intent.amountBaseUnits)) {
      throw new Error("Insufficient BSC token balance");
    }
  }

  const builtTransaction = buildBscUnsignedTransaction(
    input,
    sender,
    {
      nonce: Number(nonceBig),
      gasLimit,
      gasPrice
    }
  );

  return Object.freeze({
    network: "BSC",
    networkMode: "mainnet",
    asset: intent.asset,
    sender,
    recipient: intent.recipient,
    amount: intent.amount,
    nonce: Number(nonceBig),
    estimatedGas: estimatedGas.toString(),
    gasLimit: gasLimit.toString(),
    gasPriceWei: gasPrice.toString(),
    maximumFeeWei: maximumGasCost.toString(),
    nativeBalanceWei: nativeBalance.toString(),
    tokenBalanceBaseUnits: tokenBalance === null ? null : tokenBalance.toString(),
    builtTransaction
  });
}

function integerResource(value) {
  if (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0
  ) {
    return BigInt(value);
  }

  if (typeof value === "string" && /^\d+$/.test(value)) {
    return BigInt(value);
  }

  return 0n;
}

function chainParameter(parameters, key) {
  const entry = parameters.find(item => item && item.key === key);

  if (!entry || !/^\d+$/.test(String(entry.value))) {
    throw new Error(`Missing TRON chain parameter: ${key}`);
  }

  return BigInt(entry.value);
}

async function prepareTronTransfer(input, senderAddress) {
  const intent = prepareTransferIntent(input);

  if (intent.network !== "TRON") {
    throw new Error("TRON transfer intent required");
  }

  const sender = TronWeb.address.fromHex(
    TronWeb.address.toHex(senderAddress)
  );

  if (sender === intent.recipient) {
    throw new Error("Cannot transfer to the same TRON address");
  }

  const tronWeb = new TronWeb({ fullHost: TRON_API });

  const account = await tronWeb.trx.getAccount(sender);

  if (!account || !account.address) {
    throw new Error("TRON sender account is not activated");
  }

  const [resources, parameters] = await Promise.all([
    tronWeb.trx.getAccountResources(sender),
    tronWeb.trx.getChainParameters()
  ]);

  const energyFee = chainParameter(parameters, "getEnergyFee");
  const bandwidthFee = chainParameter(parameters, "getTransactionFee");

  const energyLimit = integerResource(resources.EnergyLimit);
  const energyUsed = integerResource(resources.EnergyUsed);
  const freeNetLimit = integerResource(resources.freeNetLimit);
  const freeNetUsed = integerResource(resources.freeNetUsed);
  const netLimit = integerResource(resources.NetLimit);
  const netUsed = integerResource(resources.NetUsed);

  const availableEnergy =
    energyLimit > energyUsed ? energyLimit - energyUsed : 0n;

  const availableBandwidth =
    (freeNetLimit > freeNetUsed ? freeNetLimit - freeNetUsed : 0n) +
    (netLimit > netUsed ? netLimit - netUsed : 0n);

  const trxBalance = integerResource(account.balance);

  let energyRequired = 0n;
  let tokenBalance = null;

  if (intent.asset === "USDT") {
    const estimate = await tronWeb.transactionBuilder.estimateEnergy(
      ASSETS.TRON.USDT.contract,
      "transfer(address,uint256)",
      {
        callValue: 0,
        feeLimit: 100000000
      },
      [
        { type: "address", value: intent.recipient },
        { type: "uint256", value: intent.amountBaseUnits }
      ],
      sender
    );

    if (
      !estimate ||
      !estimate.result ||
      estimate.result.result !== true ||
      !Number.isSafeInteger(estimate.energy_required) ||
      estimate.energy_required <= 0
    ) {
      throw new Error("TRON energy estimation failed");
    }

    energyRequired = BigInt(estimate.energy_required);

    const tokenResult = await tronWeb.transactionBuilder.triggerConstantContract(
      ASSETS.TRON.USDT.contract,
      "balanceOf(address)",
      { callValue: 0 },
      [{ type: "address", value: sender }],
      sender
    );

    const tokenHex = tokenResult &&
      tokenResult.constant_result &&
      tokenResult.constant_result[0];

    if (typeof tokenHex !== "string" || !/^[0-9a-f]+$/i.test(tokenHex)) {
      throw new Error("Unable to read TRON USDT balance");
    }

    tokenBalance = BigInt("0x" + tokenHex);

    if (tokenBalance < BigInt(intent.amountBaseUnits)) {
      throw new Error("Insufficient TRON USDT balance");
    }
  }

  if (
    intent.asset === "TRX" &&
    trxBalance < BigInt(intent.amountBaseUnits)
  ) {
    throw new Error("Insufficient TRX transfer balance");
  }

  const energyDeficit =
    energyRequired > availableEnergy
      ? energyRequired - availableEnergy
      : 0n;

  const estimatedEnergyFee = energyDeficit * energyFee;

  // feeLimit caps contract execution fees; it is not the estimated actual fee.
  let feeLimit = (estimatedEnergyFee * 130n + 99n) / 100n;

  if (feeLimit < 1000000n) {
    feeLimit = 1000000n;
  }

  if (feeLimit > 100000000n) {
    throw new Error("TRON fee limit exceeds 100 TRX safety cap");
  }

  const builtTransaction = await buildTronUnsignedTransaction(
    input,
    sender,
    {
      tronWeb,
      feeLimit: Number(feeLimit)
    }
  );

  const rawDataHex =
    builtTransaction &&
    builtTransaction.transaction &&
    builtTransaction.transaction.raw_data_hex;

  if (
    typeof rawDataHex !== "string" ||
    !/^(?:[0-9a-f]{2})+$/i.test(rawDataHex)
  ) {
    throw new Error("Unable to determine TRON transaction bandwidth");
  }

  // Include a conservative allowance for the eventual transaction signature.
  const estimatedBandwidth = BigInt(
    Buffer.from(rawDataHex, "hex").length + 80
  );

  const bandwidthDeficit =
    estimatedBandwidth > availableBandwidth
      ? estimatedBandwidth - availableBandwidth
      : 0n;

  const estimatedBandwidthFee = bandwidthDeficit * bandwidthFee;
  const estimatedNetworkFee =
    estimatedEnergyFee + estimatedBandwidthFee;

  // Reserve an additional 30% over the estimated network cost.
  const requiredFeeReserve =
    intent.asset === "USDT"
      ? feeLimit + ((estimatedBandwidthFee * 130n + 99n) / 100n)
      : ((estimatedBandwidthFee * 130n + 99n) / 100n);

  const requiredTrx =
    (intent.asset === "TRX"
      ? BigInt(intent.amountBaseUnits)
      : 0n) + requiredFeeReserve;

  if (trxBalance < requiredTrx) {
    throw new Error("Insufficient TRX for transfer amount and estimated network fees");
  }

  return Object.freeze({
    network: "TRON",
    networkMode: "mainnet",
    asset: intent.asset,
    sender,
    recipient: intent.recipient,
    amount: intent.amount,
    energyRequired: energyRequired.toString(),
    availableEnergy: availableEnergy.toString(),
    availableBandwidth: availableBandwidth.toString(),
    estimatedEnergyFeeSun: estimatedEnergyFee.toString(),
    estimatedBandwidthFeeSun: estimatedBandwidthFee.toString(),
    estimatedNetworkFeeSun: estimatedNetworkFee.toString(),
    requiredFeeReserveSun: requiredFeeReserve.toString(),
    estimatedBandwidthBytes: estimatedBandwidth.toString(),
    feeLimitSun: feeLimit.toString(),
    trxBalanceSun: trxBalance.toString(),
    tokenBalanceBaseUnits: tokenBalance === null ? null : tokenBalance.toString(),
    builtTransaction
  });
}

async function prepareNetworkTransfer(input, senderAddress) {
  if (!input || typeof input.network !== "string") {
    throw new Error("Transfer network is required");
  }

  if (input.network === "BSC") {
    return prepareBscTransfer(input, senderAddress);
  }

  if (input.network === "TRON") {
    return prepareTronTransfer(input, senderAddress);
  }

  throw new Error("Unsupported transfer network");
}

module.exports = {
  prepareBscTransfer,
  prepareTronTransfer,
  prepareNetworkTransfer
};
