"use strict";

const { tronAddressToEvm } = require("./tron-address");

const {
  Transaction,
  Interface,
  getAddress
} = require("ethers");

const { ASSETS, prepareTransferIntent } =
  require("./transfer-policy");
const { TronWeb } = require("tronweb");

const BSC_CHAIN_ID = 56;

const BSC_USD_INTERFACE = new Interface([
  "function transfer(address to, uint256 amount) returns (bool)"
]);

function validateSenderAddress(address) {
  if (typeof address !== "string" || !address.trim()) {
    throw new Error("Sender address is required");
  }

  try {
    return getAddress(address);
  } catch {
    throw new Error("Invalid BSC sender address");
  }
}

function validateTransactionParameters(params) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new Error("Transaction parameters are required");
  }

  const allowed = new Set([
    "nonce",
    "gasLimit",
    "gasPrice",
    "maxFeePerGas",
    "maxPriorityFeePerGas"
  ]);

  for (const key of Object.keys(params)) {
    if (!allowed.has(key)) {
      throw new Error(`Unsupported transaction parameter: ${key}`);
    }
  }

  if (
    !Number.isSafeInteger(params.nonce) ||
    params.nonce < 0
  ) {
    throw new Error("Invalid transaction nonce");
  }

  let gasLimit;

  try {
    gasLimit = BigInt(params.gasLimit);
  } catch {
    throw new Error("Invalid gas limit");
  }

  if (gasLimit <= 0n) {
    throw new Error("Gas limit must be positive");
  }

  const hasLegacy = params.gasPrice !== undefined;
  const hasEip1559 =
    params.maxFeePerGas !== undefined ||
    params.maxPriorityFeePerGas !== undefined;

  if (hasLegacy === hasEip1559) {
    throw new Error("Specify either legacy gas price or EIP-1559 fees");
  }

  if (hasLegacy) {
    if (BigInt(params.gasPrice) <= 0n) {
      throw new Error("Invalid gas price");
    }

    return {
      nonce: params.nonce,
      gasLimit,
      gasPrice: BigInt(params.gasPrice),
      type: 0
    };
  }

  if (
    params.maxFeePerGas === undefined ||
    params.maxPriorityFeePerGas === undefined
  ) {
    throw new Error("Both EIP-1559 fee fields are required");
  }

  const maxFeePerGas = BigInt(params.maxFeePerGas);
  const maxPriorityFeePerGas =
    BigInt(params.maxPriorityFeePerGas);

  if (
    maxFeePerGas <= 0n ||
    maxPriorityFeePerGas <= 0n ||
    maxPriorityFeePerGas > maxFeePerGas
  ) {
    throw new Error("Invalid EIP-1559 fee values");
  }

  return {
    nonce: params.nonce,
    gasLimit,
    maxFeePerGas,
    maxPriorityFeePerGas,
    type: 2
  };
}

function buildBscUnsignedTransaction(
  input,
  senderAddress,
  transactionParams
) {
  if (!input || input.network !== "BSC") {
    throw new Error("A BSC transfer intent is required");
  }

  const intent = prepareTransferIntent(input);
  const sender = validateSenderAddress(senderAddress);
  const params = validateTransactionParameters(transactionParams);

  const asset = ASSETS.BSC[intent.asset];

  let transaction;

  if (asset.type === "native") {
    transaction = {
      chainId: BSC_CHAIN_ID,
      type: params.type,
      nonce: params.nonce,
      gasLimit: params.gasLimit,
      to: intent.recipient,
      value: BigInt(intent.amountBaseUnits),
      data: "0x",
      ...(
        params.type === 0
          ? { gasPrice: params.gasPrice }
          : {
              maxFeePerGas: params.maxFeePerGas,
              maxPriorityFeePerGas: params.maxPriorityFeePerGas
            }
      )
    };
  } else {
    transaction = {
      chainId: BSC_CHAIN_ID,
      type: params.type,
      nonce: params.nonce,
      gasLimit: params.gasLimit,
      to: getAddress(asset.contract),
      value: 0n,
      data: BSC_USD_INTERFACE.encodeFunctionData(
        "transfer",
        [intent.recipient, BigInt(intent.amountBaseUnits)]
      ),
      ...(
        params.type === 0
          ? { gasPrice: params.gasPrice }
          : {
              maxFeePerGas: params.maxFeePerGas,
              maxPriorityFeePerGas: params.maxPriorityFeePerGas
            }
      )
    };
  }

  const parsed = Transaction.from(transaction);

  if (
    parsed.chainId !== BigInt(BSC_CHAIN_ID) ||
    parsed.nonce !== params.nonce ||
    parsed.from !== null
  ) {
    throw new Error("Built transaction failed validation");
  }

  return Object.freeze({
    network: "BSC",
    asset: intent.asset,
    sender,
    recipient: intent.recipient,
    amount: intent.amount,
    amountBaseUnits: intent.amountBaseUnits,
    chainId: BSC_CHAIN_ID,
    transaction: parsed.unsignedSerialized
  });
}



const TRON_USDT_INTERFACE = new Interface([
  "function transfer(address to, uint256 amount) returns (bool)"
]);

function normalizeTronAddress(address, label) {
  if (typeof address !== "string" || !TronWeb.isAddress(address)) {
    throw new Error(`Invalid TRON ${label} address`);
  }
  return TronWeb.address.fromHex(TronWeb.address.toHex(address));
}

function validateTronBlockHeader(header) {
  if (!header || typeof header !== "object") {
    throw new Error("TRON block reference is missing");
  }

  if (
    typeof header.ref_block_bytes !== "string" ||
    !/^[0-9a-fA-F]{4}$/.test(header.ref_block_bytes) ||
    typeof header.ref_block_hash !== "string" ||
    !/^[0-9a-fA-F]{16}$/.test(header.ref_block_hash) ||
    !Number.isSafeInteger(header.timestamp) ||
    !Number.isSafeInteger(header.expiration)
  ) {
    throw new Error("Invalid TRON block reference");
  }

  const now = Date.now();

  if (
    header.timestamp > now + 30000 ||
    header.timestamp < now - 120000 ||
    header.expiration <= now ||
    header.expiration <= header.timestamp ||
    header.expiration > now + 180000
  ) {
    throw new Error("TRON transaction reference has expired or is outside the allowed time window");
  }

  return header;
}

function validateTronBuiltTransaction(
  transaction,
  intent,
  sender,
  feeLimit
) {
  if (
    !transaction ||
    !transaction.raw_data ||
    !Array.isArray(transaction.raw_data.contract) ||
    transaction.raw_data.contract.length !== 1
  ) {
    throw new Error("Invalid TRON transaction structure");
  }

  const contract = transaction.raw_data.contract[0];
  const value = contract.parameter?.value;

  if (!value) {
    throw new Error("Missing TRON contract parameters");
  }

  const owner = normalizeTronAddress(value.owner_address, "sender");

  if (owner !== sender) {
    throw new Error("TRON transaction sender mismatch");
  }

  if (
    !/^[0-9a-f]{64}$/i.test(transaction.txID || "") ||
    !/^[0-9a-f]+$/i.test(transaction.raw_data_hex || "")
  ) {
    throw new Error("Invalid TRON transaction serialization");
  }

  if (intent.asset === "TRX") {
    if (contract.type !== "TransferContract") {
      throw new Error("Unexpected TRON native transfer contract");
    }

    const recipient = normalizeTronAddress(
      value.to_address,
      "recipient"
    );

    if (recipient !== intent.recipient) {
      throw new Error("TRON recipient mismatch");
    }

    if (
      !Number.isSafeInteger(value.amount) ||
      BigInt(value.amount) !== BigInt(intent.amountBaseUnits)
    ) {
      throw new Error("TRX amount mismatch");
    }
  } else {
    if (contract.type !== "TriggerSmartContract") {
      throw new Error("Unexpected TRC20 contract type");
    }

    const expectedContract = normalizeTronAddress(
      ASSETS.TRON.USDT.contract,
      "USDT contract"
    );

    const actualContract = normalizeTronAddress(
      value.contract_address,
      "contract"
    );

    if (actualContract !== expectedContract) {
      throw new Error("Unexpected TRC20 contract address");
    }

    if (BigInt(value.call_value || 0) !== 0n) {
      throw new Error("TRC20 transaction must not transfer native TRX");
    }

    if (value.call_token_value || value.token_id) {
      throw new Error("Unexpected TRC20 transaction token fields");
    }

    const expectedData = TRON_USDT_INTERFACE
      .encodeFunctionData("transfer", [
        tronAddressToEvm(intent.recipient),
        BigInt(intent.amountBaseUnits)
      ])
      .slice(2)
      .toLowerCase();

    if (
      typeof value.data !== "string" ||
      value.data.toLowerCase() !== expectedData
    ) {
      throw new Error("TRC20 transfer data mismatch");
    }

    if (
      !Number.isSafeInteger(transaction.raw_data.fee_limit) ||
      transaction.raw_data.fee_limit <= 0 ||
      transaction.raw_data.fee_limit > feeLimit
    ) {
      throw new Error("Invalid TRC20 fee limit");
    }
  }

  return true;
}

async function buildTronUnsignedTransaction(
  input,
  senderAddress,
  options = {}
) {
  if (!input || input.network !== "TRON") {
    throw new Error("A TRON transfer intent is required");
  }

  const intent = prepareTransferIntent(input);
  const sender = normalizeTronAddress(senderAddress, "sender");

  if (sender === intent.recipient) {
    throw new Error("Cannot transfer to the same TRON account");
  }

  const tronWeb = options.tronWeb || new TronWeb({
    fullHost: "https://api.trongrid.io"
  });

  const feeLimit = options.feeLimit ?? 100000000;

  if (
    !Number.isSafeInteger(feeLimit) ||
    feeLimit <= 0 ||
    feeLimit > 100000000
  ) {
    throw new Error("Invalid TRON fee limit");
  }

  const blockHeader = validateTronBlockHeader(
    await tronWeb.trx.getCurrentRefBlockParams()
  );

  let transaction;

  if (intent.asset === "TRX") {
    const amount = BigInt(intent.amountBaseUnits);

    if (amount > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error("TRX amount exceeds safe integer range");
    }

    transaction = await tronWeb.transactionBuilder.sendTrx(
      intent.recipient,
      Number(amount),
      sender,
      { blockHeader }
    );
  } else {
    const result = await tronWeb.transactionBuilder.triggerSmartContract(
      ASSETS.TRON.USDT.contract,
      "transfer(address,uint256)",
      {
        txLocal: true,
        feeLimit,
        callValue: 0,
        blockHeader
      },
      [
        { type: "address", value: intent.recipient },
        { type: "uint256", value: intent.amountBaseUnits }
      ],
      sender
    );

    if (!result?.result?.result || !result.transaction) {
      throw new Error("TRC20 transaction construction failed");
    }

    transaction = result.transaction;
  }

  validateTronBuiltTransaction(
    transaction,
    intent,
    sender,
    feeLimit
  );

  return Object.freeze({
    network: "TRON",
    asset: intent.asset,
    sender,
    recipient: intent.recipient,
    amount: intent.amount,
    amountBaseUnits: intent.amountBaseUnits,
    transaction
  });
}

module.exports = {
  buildBscUnsignedTransaction,
  buildTronUnsignedTransaction
};
