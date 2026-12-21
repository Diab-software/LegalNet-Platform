"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const { Transaction, Interface, getAddress } = require("ethers");
const {
  buildBscUnsignedTransaction
} = require("../core/transaction-builder");
const { ASSETS } = require("../core/transfer-policy");

const SENDER = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
const RECIPIENT = "0x0312b61C375D01757Cd9034E87F46e0eDF10Fed9";

const FEES = {
  nonce: 3,
  gasLimit: "21000",
  gasPrice: "3000000000"
};

const TOKEN_FEES = {
  nonce: 4,
  gasLimit: "65000",
  maxFeePerGas: "4000000000",
  maxPriorityFeePerGas: "1000000000"
};

const tokenInterface = new Interface([
  "function transfer(address to, uint256 amount) returns (bool)"
]);

test("builds an unsigned BNB transfer with exact recipient and amount", () => {
  const result = buildBscUnsignedTransaction(
    {
      network: "BSC",
      asset: "BNB",
      recipient: RECIPIENT,
      amount: "0.25"
    },
    SENDER,
    FEES
  );

  const tx = Transaction.from(result.transaction);

  assert.equal(result.network, "BSC");
  assert.equal(result.asset, "BNB");
  assert.equal(result.sender, getAddress(SENDER));
  assert.equal(tx.chainId, 56n);
  assert.equal(tx.to, getAddress(RECIPIENT));
  assert.equal(tx.value, 250000000000000000n);
  assert.equal(tx.data, "0x");
  assert.equal(tx.nonce, 3);
  assert.equal(tx.from, null);
  assert.equal(tx.signature, null);
});

test("builds an unsigned BSC-USD transfer with exact contract, recipient and amount", () => {
  const result = buildBscUnsignedTransaction(
    {
      network: "BSC",
      asset: "BSC_USD",
      recipient: RECIPIENT,
      amount: "12.5"
    },
    SENDER,
    TOKEN_FEES
  );

  const tx = Transaction.from(result.transaction);

  assert.equal(tx.chainId, 56n);
  assert.equal(tx.to, getAddress(ASSETS.BSC.BSC_USD.contract));
  assert.equal(tx.value, 0n);
  assert.equal(tx.nonce, 4);
  assert.equal(tx.from, null);
  assert.equal(tx.signature, null);

  const decoded = tokenInterface.decodeFunctionData(
    "transfer",
    tx.data
  );

  assert.equal(decoded[0], getAddress(RECIPIENT));
  assert.equal(decoded[1], 12500000000000000000n);
});

test("rejects a non-BSC transfer intent", () => {
  assert.throws(() => buildBscUnsignedTransaction(
    {
      network: "TRON",
      asset: "TRX",
      recipient: "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH",
      amount: "1"
    },
    SENDER,
    FEES
  ));
});

test("rejects an invalid sender address", () => {
  assert.throws(() => buildBscUnsignedTransaction(
    {
      network: "BSC",
      asset: "BNB",
      recipient: RECIPIENT,
      amount: "1"
    },
    "invalid",
    FEES
  ));
});

test("rejects unsupported transaction parameters", () => {
  assert.throws(() => buildBscUnsignedTransaction(
    {
      network: "BSC",
      asset: "BNB",
      recipient: RECIPIENT,
      amount: "1"
    },
    SENDER,
    { ...FEES, from: SENDER }
  ));
});

test("rejects invalid nonce", () => {
  assert.throws(() => buildBscUnsignedTransaction(
    {
      network: "BSC",
      asset: "BNB",
      recipient: RECIPIENT,
      amount: "1"
    },
    SENDER,
    { ...FEES, nonce: -1 }
  ));
});

test("rejects invalid EIP-1559 fee relationship", () => {
  assert.throws(() => buildBscUnsignedTransaction(
    {
      network: "BSC",
      asset: "BSC_USD",
      recipient: RECIPIENT,
      amount: "1"
    },
    SENDER,
    {
      nonce: 0,
      gasLimit: "65000",
      maxFeePerGas: "100",
      maxPriorityFeePerGas: "200"
    }
  ));
});
