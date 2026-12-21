"use strict";

const http = require("http");
const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");

const { verifyMessage, getAddress } = require("ethers");
const { TronWeb } = require("tronweb");

const HOST = "127.0.0.1";
const PORT = 4174;
const MAX_BODY = 8192;
const REQUEST_TIMEOUT = 5000;

const SECRET_FILE = path.join(
  os.homedir(),
  ".legalnet-wallet-verifier-secret"
);

const secret = fs.readFileSync(SECRET_FILE, "utf8").trim();

if (!/^[a-f0-9]{64}$/i.test(secret)) {
  throw new Error("Invalid verifier secret configuration");
}

const secretBuffer = Buffer.from(secret, "hex");
const tron = new TronWeb({ fullHost: "https://api.trongrid.io" });

function send(res, status, data) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  });
  res.end(JSON.stringify(data));
}

function authenticate(req) {
  const supplied = req.headers["x-legalnet-internal-key"];

  if (typeof supplied !== "string" || !/^[a-f0-9]{64}$/i.test(supplied)) {
    return false;
  }

  const candidate = Buffer.from(supplied, "hex");

  return candidate.length === secretBuffer.length &&
    crypto.timingSafeEqual(candidate, secretBuffer);
}

async function verify(payload) {
  const { network, message, signature } = payload;

  if (
    typeof message !== "string" ||
    message.length < 1 ||
    Buffer.byteLength(message, "utf8") > 2048 ||
    typeof signature !== "string"
  ) {
    throw new Error("Invalid input");
  }

  if (network === "BSC") {
    if (!/^0x[a-fA-F0-9]{130}$/.test(signature)) {
      throw new Error("Invalid signature");
    }

    const recovered = verifyMessage(message, signature);

    return {
      valid: true,
      network: "BSC",
      address: getAddress(recovered)
    };
  }

  if (network === "TRON") {
    if (!/^0x[a-fA-F0-9]{130}$/i.test(signature)) {
      throw new Error("Invalid signature");
    }

    const recovered = await tron.trx.verifyMessageV2(
      message,
      signature
    );

    if (
      typeof recovered !== "string" ||
      !/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(recovered)
    ) {
      throw new Error("Verification failed");
    }

    return {
      valid: true,
      network: "TRON",
      address: recovered
    };
  }

  throw new Error("Unsupported network");
}

const server = http.createServer(async (req, res) => {
  if (req.method !== "POST" || req.url !== "/verify") {
    return send(res, 404, { error: "Not found" });
  }

  if (!authenticate(req)) {
    return send(res, 401, { error: "Unauthorized" });
  }

  if (!/^application\/json(?:\s*;|$)/i.test(req.headers["content-type"] || "")) {
    return send(res, 415, { error: "Unsupported content type" });
  }

  const declaredLength = Number(req.headers["content-length"] || 0);

  if (declaredLength > MAX_BODY) {
    return send(res, 413, { error: "Request too large" });
  }

  let body = "";
  let finished = false;

  req.setTimeout(REQUEST_TIMEOUT, () => {
    req.destroy();
  });

  req.on("data", chunk => {
    body += chunk.toString("utf8");

    if (Buffer.byteLength(body, "utf8") > MAX_BODY) {
      finished = true;
      send(res, 413, { error: "Request too large" });
      req.destroy();
    }
  });

  req.on("end", async () => {
    if (finished) return;

    try {
      const payload = JSON.parse(body);

      if (
        !payload ||
        typeof payload !== "object" ||
        Array.isArray(payload) ||
        Object.keys(payload).sort().join(",") !== "message,network,signature"
      ) {
        return send(res, 400, { error: "Invalid request schema" });
      }

      const result = await verify(payload);
      send(res, 200, result);
    } catch {
      send(res, 400, { error: "Signature verification failed" });
    }
  });
});

server.requestTimeout = REQUEST_TIMEOUT;
server.headersTimeout = 3000;
server.keepAliveTimeout = 1000;

server.listen(PORT, HOST, () => {
  console.log(`Wallet verifier listening on ${HOST}:${PORT}`);
});

server.on("error", () => {
  console.error("Wallet verifier could not start.");
  process.exitCode = 1;
});
