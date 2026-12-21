"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { prepareTransferIntent } = require("../core/transfer-policy");

const BSC_ADDRESS = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
const TRON_ADDRESS = "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH";

test("prepares BNB transfer", () => {
  const result = prepareTransferIntent({
    network: "BSC",
    asset: "BNB",
    recipient: BSC_ADDRESS,
    amount: "0.25"
  });

  assert.equal(result.amountBaseUnits, "250000000000000000");
  assert.equal(result.type, "native");
});

test("prepares BSC-USD transfer", () => {
  const result = prepareTransferIntent({
    network: "BSC",
    asset: "BSC_USD",
    recipient: BSC_ADDRESS,
    amount: "12.5"
  });

  assert.equal(result.amountBaseUnits, "12500000000000000000");
  assert.equal(result.type, "token");
});

test("prepares TRX transfer", () => {
  const result = prepareTransferIntent({
    network: "TRON",
    asset: "TRX",
    recipient: TRON_ADDRESS,
    amount: "3.125"
  });

  assert.equal(result.amountBaseUnits, "3125000");
  assert.equal(result.type, "native");
});

test("prepares TRC20 USDT transfer", () => {
  const result = prepareTransferIntent({
    network: "TRON",
    asset: "USDT",
    recipient: TRON_ADDRESS,
    amount: "10.25"
  });

  assert.equal(result.amountBaseUnits, "10250000");
  assert.equal(result.type, "token");
});

test("rejects zero amount", () => {
  assert.throws(() => prepareTransferIntent({
    network: "BSC",
    asset: "BNB",
    recipient: BSC_ADDRESS,
    amount: "0"
  }));
});

test("rejects excessive decimal precision", () => {
  assert.throws(() => prepareTransferIntent({
    network: "TRON",
    asset: "USDT",
    recipient: TRON_ADDRESS,
    amount: "1.1234567"
  }));
});

test("rejects invalid recipient", () => {
  assert.throws(() => prepareTransferIntent({
    network: "BSC",
    asset: "BNB",
    recipient: "invalid",
    amount: "1"
  }));
});

test("rejects unsupported asset", () => {
  assert.throws(() => prepareTransferIntent({
    network: "BSC",
    asset: "USDT",
    recipient: BSC_ADDRESS,
    amount: "1"
  }));
});
