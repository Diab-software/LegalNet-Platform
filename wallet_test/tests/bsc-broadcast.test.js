"use strict";

const assert = require("node:assert/strict");
const { Wallet, parseUnits, keccak256 } = require("ethers");

const {
  broadcastSignedTransaction
} = require("../core/network-broadcast");

async function main() {
  const originalFetch = global.fetch;

  try {
    const wallet = Wallet.createRandom();
    const recipient = "0x000000000000000000000000000000000000dEaD";

    const feeQuote = {
      gasLimit: "21000",
      gasPriceWei: "3000000000"
    };

    const rawTransaction = await wallet.signTransaction({
      chainId: 56,
      nonce: 0,
      gasLimit: 21000,
      gasPrice: 3000000000n,
      to: recipient,
      value: parseUnits("0.01", 18),
      data: "0x"
    });

    const signed = {
      network: "BSC",
      chainId: 56,
      address: wallet.address,
      rawTransaction
    };

    const expected = {
      network: "BSC",
      asset: "BNB",
      sender: wallet.address,
      recipient,
      amount: "0.01",
      feeQuote
    };

    let broadcastCount = 0;

    // 1. Successful simulated broadcast
    global.fetch = async (url, options) => {
      const body = JSON.parse(options.body);

      if (body.method === "eth_chainId") {
        return new Response(JSON.stringify({
          jsonrpc: "2.0",
          id: 731,
          result: "0x38"
        }), { status: 200 });
      }

      if (body.method === "eth_sendRawTransaction") {
        broadcastCount++;

        assert.equal(
          body.params[0],
          rawTransaction
        );

        return new Response(JSON.stringify({
          jsonrpc: "2.0",
          id: 731,
          result: keccak256(rawTransaction)
        }), { status: 200 });
      }

      throw new Error("Unexpected RPC method");
    };

    const result = await broadcastSignedTransaction(
      signed,
      expected
    );

    assert.equal(result.network, "BSC");
    assert.equal(result.status, "broadcast_submitted");
    assert.equal(result.txid, keccak256(rawTransaction));
    assert.equal(broadcastCount, 1);

    console.log("1. Valid BSC broadcast simulation: PASS");

    // 2. Wrong network must prevent broadcasting
    broadcastCount = 0;

    global.fetch = async () => new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 731,
        result: "0x1"
      }),
      { status: 200 }
    );

    await assert.rejects(
      broadcastSignedTransaction(signed, expected),
      /BSC ليس على الشبكة الرئيسية المطلوبة/
    );

    assert.equal(broadcastCount, 0);

    console.log("2. Wrong BSC network rejected: PASS");

    // 3. Wrong fee quote must prevent network access
    let requestCount = 0;

    global.fetch = async () => {
      requestCount++;
      throw new Error("Unexpected network request");
    };

    await assert.rejects(
      broadcastSignedTransaction(signed, {
        ...expected,
        feeQuote: {
          gasLimit: "22000",
          gasPriceWei: "3000000000"
        }
      }),
      /رسوم BSC لا تطابق العرض المعتمد/
    );

    assert.equal(requestCount, 0);

    console.log("3. Incorrect fee quote rejected: PASS");

    // 4. Wrong sender must prevent network access
    requestCount = 0;

    await assert.rejects(
      broadcastSignedTransaction(signed, {
        ...expected,
        sender: Wallet.createRandom().address
      })
    );

    assert.equal(requestCount, 0);

    console.log("4. Sender mismatch rejected: PASS");

    // 5. Incorrect returned transaction hash
    broadcastCount = 0;

    global.fetch = async (url, options) => {
      const body = JSON.parse(options.body);

      if (body.method === "eth_chainId") {
        return new Response(JSON.stringify({
          jsonrpc: "2.0",
          id: 731,
          result: "0x38"
        }), { status: 200 });
      }

      if (body.method === "eth_sendRawTransaction") {
        broadcastCount++;

        return new Response(JSON.stringify({
          jsonrpc: "2.0",
          id: 731,
          result: "0x" + "11".repeat(32)
        }), { status: 200 });
      }

      throw new Error("Unexpected RPC method");
    };

    await assert.rejects(
      broadcastSignedTransaction(signed, expected),
      /لم يتطابق معرّف معاملة BSC/
    );

    assert.equal(broadcastCount, 1);

    console.log("5. Incorrect returned transaction hash detected: PASS");

    console.log("All BSC broadcast tests completed.");
    console.log("No real network requests or transactions performed.");

  } finally {
    global.fetch = originalFetch;
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
