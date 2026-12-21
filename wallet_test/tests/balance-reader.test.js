"use strict";

const assert = require("node:assert/strict");
const { readAllBalances } = require("../core/balance-reader");
const { deriveAccountSet } = require("../core/wallet-core");

const TEST_PHRASE =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

const ACCOUNT = {
  BSC: {
    address: "0x83092F4795bAbB29C87c57f29e1BDAefE99cFA35"
  },
  TRON: {
    address: "TX9YZVx6u1V8emosj5ks1zdhoNZktUyWCY"
  }
};

const TRON_USDT =
  "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";

function response(data, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => data
  };
}

function successfulFetch(url, options = {}) {
  if (url.includes("bnbchain.org")) {
    const body = JSON.parse(options.body);

    const values = {
      eth_chainId: "0x38",
      eth_getBalance: "0x0",
      eth_call: body.params?.[0]?.data === "0x313ce567"
        ? "0x12"
        : "0x0"
    };

    return Promise.resolve(response({
      jsonrpc: "2.0",
      id: 1,
      result: values[body.method]
    }));
  }

  return Promise.resolve(response({
    success: true,
    data: [{
      balance: "0",
      trc20: [{ [TRON_USDT]: "0" }]
    }]
  }));
}

function tronFailureFetch(url, options) {
  if (url.includes("bnbchain.org")) {
    return successfulFetch(url, options);
  }

  return Promise.resolve(response({
    success: true,
    data: []
  }));
}

function bscFailureFetch(url, options) {
  if (url.includes("bnbchain.org")) {
    const body = JSON.parse(options.body);

    return Promise.resolve(response({
      jsonrpc: "2.0",
      id: 1,
      result: body.method === "eth_chainId" ? "0x1" : "0x0"
    }));
  }

  return successfulFetch(url, options);
}

(async () => {
  console.log("===== BALANCE READER TESTS =====");

  const result = await readAllBalances(ACCOUNT, {
    fetchImpl: successfulFetch
  });

  assert.equal(result.bsc.BNB, "0");
  assert.equal(result.bsc.BSC_USD, "0");
  assert.equal(result.tron.TRX, "0");
  assert.equal(result.tron.USDT_TRC20, "0");
  assert.equal(result.errors.bsc, null);
  assert.equal(result.errors.tron, null);
  assert.ok(result.updatedAt);

  console.log("Both networks successful: PASS");

  const derivedAccounts = deriveAccountSet(TEST_PHRASE, 3);
  const observedAddresses = [];

  const accountFetch = async (url, options = {}) => {
    if (url.includes("bnbchain.org")) {
      const body = JSON.parse(options.body);
      const params = body.params || [];

      if (body.method === "eth_getBalance") {
        observedAddresses.push({
          network: "BSC",
          address: params[0]
        });
      }

      if (
        body.method === "eth_call" &&
        params[0]?.data?.startsWith("0x70a08231")
      ) {
        observedAddresses.push({
          network: "BSC_TOKEN",
          address: "0x" + params[0].data.slice(-40)
        });
      }

      return successfulFetch(url, options);
    }

    observedAddresses.push({
      network: "TRON",
      address: decodeURIComponent(url.split("/v1/accounts/")[1].split("?")[0])
    });

    return successfulFetch(url, options);
  };

  for (const account of derivedAccounts) {
    const accountResult = await readAllBalances(account, {
      fetchImpl: accountFetch
    });

    assert.ok(accountResult.bsc);
    assert.ok(accountResult.tron);
    assert.equal(accountResult.errors.bsc, null);
    assert.equal(accountResult.errors.tron, null);
  }

  for (const account of derivedAccounts) {
    const bscAddress = account.BSC.address.toLowerCase();
    const tronAddress = account.TRON.address;

    assert.ok(observedAddresses.some(
      item => item.network === "BSC" &&
        item.address.toLowerCase() === bscAddress
    ));

    assert.ok(observedAddresses.some(
      item => item.network === "BSC_TOKEN" &&
        item.address.toLowerCase() === bscAddress
    ));

    assert.ok(observedAddresses.some(
      item => item.network === "TRON" &&
        item.address === tronAddress
    ));
  }

  console.log("Three accounts balance address isolation: PASS");


  const activeTron = await readAllBalances(ACCOUNT, {
    fetchImpl: async (url, options) => {
      if (url.includes("bnbchain.org")) {
        return successfulFetch(url, options);
      }

      return response({
        success: true,
        data: [{
          balance: "1234567",
          trc20: [{ [TRON_USDT]: "123456789" }]
        }]
      });
    }
  });

  assert.equal(activeTron.tron.TRX, "1.234567");
  assert.equal(activeTron.tron.USDT_TRC20, "123.456789");
  assert.equal(activeTron.tron.accountStatus, undefined);
  assert.equal(activeTron.errors.tron, null);

  console.log("Active TRON balances precision: PASS");

  const tronFailed = await readAllBalances(ACCOUNT, {
    fetchImpl: tronFailureFetch
  });

  assert.ok(tronFailed.bsc);
  assert.equal(tronFailed.bsc.BNB, "0");
  assert.equal(tronFailed.tron.TRX, "0");
  assert.equal(tronFailed.tron.USDT_TRC20, "0");
  assert.equal(tronFailed.tron.accountStatus, "not_activated");
  assert.equal(tronFailed.errors.tron, null);
  assert.equal(tronFailed.errors.bsc, null);

  console.log("BSC works when TRON fails: PASS");

  const bscFailed = await readAllBalances(ACCOUNT, {
    fetchImpl: bscFailureFetch
  });

  assert.equal(bscFailed.bsc, null);
  assert.match(bscFailed.errors.bsc, /Unexpected BSC network/);
  assert.ok(bscFailed.tron);
  assert.equal(bscFailed.tron.TRX, "0");
  assert.equal(bscFailed.errors.tron, null);

  console.log("TRON works when BSC fails: PASS");

  const bothFailed = await readAllBalances(ACCOUNT, {
    fetchImpl: async () => {
      throw new Error("Connection failed");
    }
  });

  assert.equal(bothFailed.bsc, null);
  assert.equal(bothFailed.tron, null);
  assert.match(bothFailed.errors.bsc, /Connection failed/);
  assert.match(bothFailed.errors.tron, /Connection failed/);

  console.log("Both network failures handled: PASS");

  const httpFailure = await readAllBalances(ACCOUNT, {
    fetchImpl: async (url, options) => {
      if (url.includes("bnbchain.org")) {
        return response({}, 503);
      }
      return successfulFetch(url, options);
    }
  });

  assert.match(httpFailure.errors.bsc, /BSC HTTP 503/);
  assert.ok(httpFailure.tron);

  console.log("BSC HTTP error isolated: PASS");

  const timeout = await readAllBalances(ACCOUNT, {
    fetchImpl: async (url, options) => new Promise((resolve, reject) => {
      options.signal.addEventListener("abort", () => {
        reject(new Error("Aborted"));
      });
    }),
    timeoutMs: 10
  });

  assert.match(timeout.errors.bsc, /timed out/);
  assert.match(timeout.errors.tron, /timed out/);

  console.log("Network timeouts handled: PASS");

  await assert.rejects(
    readAllBalances(ACCOUNT, {
      fetchImpl: successfulFetch,
      timeoutMs: 0
    }),
    /Invalid network timeout/
  );

  console.log("Invalid timeout rejected: PASS");

  console.log("===============================");
  console.log("ALL BALANCE READER TESTS PASSED");
})().catch(error => {
  console.error("TEST FAILURE:", error);
  process.exitCode = 1;
});
