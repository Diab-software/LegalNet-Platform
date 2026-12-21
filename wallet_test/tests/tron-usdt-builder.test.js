"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { Interface } = require("ethers");
const { TronWeb } = require("tronweb");

const {
  buildTronUnsignedTransaction
} = require("../core/transaction-builder");

const { ASSETS } = require("../core/transfer-policy");

const SENDER = TronWeb.address.fromPrivateKey(
  "0000000000000000000000000000000000000000000000000000000000000001"
);

const RECIPIENT = TronWeb.address.fromPrivateKey(
  "0000000000000000000000000000000000000000000000000000000000000002"
);

const CONTRACT = ASSETS.TRON.USDT.contract;

const tokenInterface = new Interface([
  "function transfer(address to, uint256 amount) returns (bool)"
]);

function makeMockTronWeb(options = {}) {
  const timestamp = Date.now();

  const transaction = {
    txID: "a".repeat(64),
    raw_data_hex: "1234abcd",
    raw_data: {
      fee_limit: 1000000,
      contract: [
        {
          type: "TriggerSmartContract",
          parameter: {
            value: {
              owner_address: SENDER,
              contract_address: CONTRACT,
              call_value: 0,
              data: options.data || tokenInterface.encodeFunctionData(
                "transfer",
                [
                  "0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF",
                  1250000n
                ]
              ).slice(2)
            }
          }
        }
      ]
    }
  };

  const calls = {};

  return {
    calls,
    transaction,
    trx: {
      async getCurrentRefBlockParams() {
        return {
          ref_block_bytes: "1234",
          ref_block_hash: "1234567890abcdef",
          timestamp,
          expiration: timestamp + 60000
        };
      }
    },
    transactionBuilder: {
      async triggerSmartContract(...args) {
        calls.triggerSmartContract = args;

        return {
          result: { result: true },
          transaction
        };
      }
    }
  };
}

test("builds a valid unsigned TRON USDT transaction", async () => {
  const mock = makeMockTronWeb();

  const result = await buildTronUnsignedTransaction(
    {
      network: "TRON",
      asset: "USDT",
      recipient: RECIPIENT,
      amount: "1.25"
    },
    SENDER,
    { tronWeb: mock }
  );

  assert.equal(result.network, "TRON");
  assert.equal(result.asset, "USDT");
  assert.equal(result.sender, SENDER);
  assert.equal(result.recipient, RECIPIENT);
  assert.equal(result.amountBaseUnits, "1250000");

  const args = mock.calls.triggerSmartContract;

  assert.equal(args[0], CONTRACT);
  assert.equal(args[1], "transfer(address,uint256)");
  assert.equal(args[3][0].type, "address");
  assert.equal(args[3][0].value, RECIPIENT);
  assert.equal(args[3][1].type, "uint256");
  assert.equal(args[3][1].value, "1250000");
  assert.equal(args[4], SENDER);

  assert.equal(result.transaction, mock.transaction);
});

test("rejects TRON USDT transaction with altered transfer data", async () => {
  const wrongData = tokenInterface.encodeFunctionData(
    "transfer",
    [
      "0x0000000000000000000000000000000000000001",
      1250000n
    ]
  ).slice(2);

  const mock = makeMockTronWeb({ data: wrongData });

  await assert.rejects(
    () => buildTronUnsignedTransaction(
      {
        network: "TRON",
        asset: "USDT",
        recipient: RECIPIENT,
        amount: "1.25"
      },
      SENDER,
      { tronWeb: mock }
    ),
    /TRC20 transfer data mismatch/
  );
});
