"use strict";

const BSC_RPC = "https://bsc-dataseed.bnbchain.org";
const TRON_API = "https://api.trongrid.io";

const BSC_TOKEN = "0x55d398326f99059fF775485246999027B3197955";
const TRON_USDT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";

const DEFAULT_TIMEOUT = 12000;

function formatUnits(value, decimals) {
  const amount = BigInt(value);
  const base = 10n ** BigInt(decimals);
  const whole = amount / base;

  const fraction = (amount % base)
    .toString()
    .padStart(decimals, "0")
    .replace(/0+$/, "");

  return fraction ? `${whole}.${fraction}` : whole.toString();
}

async function fetchWithTimeout(
  url,
  options,
  fetchImpl,
  timeoutMs
) {
  const controller = new AbortController();

  const timer = setTimeout(
    () => controller.abort(),
    timeoutMs
  );

  try {
    return await fetchImpl(url, {
      ...options,
      signal: controller.signal
    });
  } catch (error) {
    if (controller.signal.aborted) {
      throw new Error("Network request timed out");
    }

    throw error;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchTronWithRetry(
  url,
  options,
  fetchImpl,
  timeoutMs
) {
  const maxAttempts = 3;

  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    const response = await fetchWithTimeout(
      url,
      options,
      fetchImpl,
      timeoutMs
    );

    if (
      response.status !== 429 &&
      !(response.status >= 500 && response.status <= 599)
    ) {
      return response;
    }

    if (attempt === maxAttempts) {
      return response;
    }

    const retryAfter = response.headers?.get("retry-after");
    let delayMs = attempt * 1000;

    if (retryAfter) {
      const seconds = Number(retryAfter);

      if (Number.isFinite(seconds) && seconds >= 0) {
        delayMs = Math.min(seconds * 1000, 10000);
      } else {
        const retryDate = Date.parse(retryAfter);

        if (Number.isFinite(retryDate)) {
          delayMs = Math.min(
            Math.max(retryDate - Date.now(), 0),
            10000
          );
        }
      }
    }

    await new Promise(resolve => setTimeout(resolve, delayMs));
  }

  throw new Error("TRON request retry limit reached");
}

async function bscRpc(method, params, fetchImpl, timeoutMs) {
  const response = await fetchWithTimeout(
    BSC_RPC,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method,
        params
      })
    },
    fetchImpl,
    timeoutMs
  );

  if (!response.ok) {
    throw new Error(`BSC HTTP ${response.status}`);
  }

  const data = await response.json();

  if (
    !data ||
    data.error ||
    typeof data.result !== "string" ||
    !/^0x[0-9a-fA-F]+$/.test(data.result)
  ) {
    throw new Error("Invalid BSC RPC response");
  }

  return data.result;
}

async function readBsc(address, fetchImpl, timeoutMs) {
  const chainId = await bscRpc(
    "eth_chainId",
    [],
    fetchImpl,
    timeoutMs
  );

  if (chainId !== "0x38") {
    throw new Error("Unexpected BSC network");
  }

  const tokenData = "0x70a08231" +
    address.slice(2).toLowerCase().padStart(64, "0");

  const [nativeRaw, tokenRaw, decimalsRaw] = await Promise.all([
    bscRpc("eth_getBalance", [address, "latest"], fetchImpl, timeoutMs),

    bscRpc("eth_call", [
      { to: BSC_TOKEN, data: tokenData },
      "latest"
    ], fetchImpl, timeoutMs),

    bscRpc("eth_call", [
      { to: BSC_TOKEN, data: "0x313ce567" },
      "latest"
    ], fetchImpl, timeoutMs)
  ]);

  const decimals = Number(BigInt(decimalsRaw));

  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) {
    throw new Error("Invalid BSC token decimals");
  }

  return {
    BNB: formatUnits(BigInt(nativeRaw), 18),
    BSC_USD: formatUnits(BigInt(tokenRaw), decimals)
  };
}

async function readTron(address, fetchImpl, timeoutMs) {
  const response = await fetchTronWithRetry(
    `${TRON_API}/v1/accounts/${encodeURIComponent(address)}`,
    {},
    fetchImpl,
    timeoutMs
  );

  if (!response.ok) {
    throw new Error(`TRON HTTP ${response.status}`);
  }

  const result = await response.json();

  if (
    !result ||
    result.success === false ||
    !Array.isArray(result.data)
  ) {
    throw new Error("Invalid TRON API response");
  }

  const account = result.data[0];

  if (!account || typeof account !== "object") {
    return {
      TRX: "0",
      USDT_TRC20: "0",
      accountStatus: "not_activated"
    };
  }

  const balance = account.balance;

  if (
    !(
      (typeof balance === "string" && /^\d+$/.test(balance)) ||
      (typeof balance === "number" &&
        Number.isSafeInteger(balance) &&
        balance >= 0)
    )
  ) {
    throw new Error("Invalid TRON account balance");
  }

  const tokens = account.trc20;

  if (tokens !== undefined && !Array.isArray(tokens)) {
    throw new Error("Invalid TRON token balances");
  }

  const usdtEntry = (tokens || []).find(item =>
    item &&
    Object.prototype.hasOwnProperty.call(item, TRON_USDT)
  );

  const usdtRaw = usdtEntry
    ? usdtEntry[TRON_USDT]
    : "0";

  if (
    typeof usdtRaw !== "string" ||
    !/^\d+$/.test(usdtRaw)
  ) {
    throw new Error("Invalid TRON USDT balance");
  }

  return {
    TRX: formatUnits(BigInt(balance), 6),
    USDT_TRC20: formatUnits(BigInt(usdtRaw), 6)
  };
}

async function readAllBalances(account, options = {}) {
  if (
    !account ||
    !account.BSC ||
    !account.TRON ||
    typeof account.BSC.address !== "string" ||
    !/^0x[0-9a-fA-F]{40}$/.test(account.BSC.address) ||
    typeof account.TRON.address !== "string" ||
    !/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(account.TRON.address)
  ) {
    throw new Error("Invalid public wallet addresses");
  }

  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const timeoutMs = options.timeoutMs === undefined
    ? DEFAULT_TIMEOUT
    : options.timeoutMs;

  if (typeof fetchImpl !== "function") {
    throw new Error("Fetch is not available");
  }

  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error("Invalid network timeout");
  }

  const [bscResult, tronResult] = await Promise.allSettled([
    readBsc(account.BSC.address, fetchImpl, timeoutMs),
    readTron(account.TRON.address, fetchImpl, timeoutMs)
  ]);

  const bsc = bscResult.status === "fulfilled"
    ? bscResult.value
    : null;

  const tron = tronResult.status === "fulfilled"
    ? tronResult.value
    : null;

  return {
    bsc,
    tron,
    errors: {
      bsc: bscResult.status === "rejected"
        ? bscResult.reason?.message || "BSC read failed"
        : null,
      tron: tronResult.status === "rejected"
        ? tronResult.reason?.message || "TRON read failed"
        : null
    },
    updatedAt: new Date().toISOString()
  };
}

module.exports = { readAllBalances };
