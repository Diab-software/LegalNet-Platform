"use strict";

const assert = require("node:assert/strict");
const {
  verifyTronMainnet
} = require("../core/network-broadcast");

async function test() {
  const originalFetch = global.fetch;

  try {
    // Mainnet response
    global.fetch = async () => new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 731,
        result: "0x2b6653dc"
      }),
      { status: 200 }
    );

    assert.equal(await verifyTronMainnet(), undefined);
    console.log("TRON Mainnet accepted: PASS");

    // Wrong network
    global.fetch = async () => new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 731,
        result: "0x12345678"
      }),
      { status: 200 }
    );

    await assert.rejects(
      verifyTronMainnet(),
      /اتصال TRON ليس على Mainnet المطلوبة/
    );
    console.log("Wrong TRON network rejected: PASS");

    // Invalid response ID
    global.fetch = async () => new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 999,
        result: "0x2b6653dc"
      }),
      { status: 200 }
    );

    await assert.rejects(verifyTronMainnet());
    console.log("Invalid RPC response rejected: PASS");

    console.log("No network broadcast performed.");
  } finally {
    global.fetch = originalFetch;
  }
}

test().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
