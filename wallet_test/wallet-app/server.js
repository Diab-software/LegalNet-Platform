"use strict";

const http = require("http");
const fs = require("fs");
const path = require("path");

const ROOT = path.resolve(__dirname, "dist");
const PORT = 4173;

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8"
};

const SECURITY_HEADERS = {
  "Content-Security-Policy": [
    "default-src 'self'",
    "base-uri 'none'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "font-src 'self'",
    "img-src 'self' data:",
    "connect-src https://bsc-dataseed.bnbchain.org https://api.trongrid.io",
    "upgrade-insecure-requests"
  ].join("; "),
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Cache-Control": "no-store"
};

function respond(res, status, headers, body) {
  res.writeHead(status, { ...SECURITY_HEADERS, ...headers });
  res.end(body);
}

const server = http.createServer((req, res) => {
  if (req.method !== "GET" && req.method !== "HEAD") {
    return respond(res, 405, { "Content-Type": "text/plain; charset=utf-8" }, "Method Not Allowed");
  }

  let pathname;

  try {
    pathname = new URL(req.url, "http://127.0.0.1").pathname;
  } catch {
    return respond(res, 400, { "Content-Type": "text/plain; charset=utf-8" }, "Bad Request");
  }

  const requested = pathname === "/" ? "index.html" : pathname.slice(1);
  const file = path.resolve(ROOT, requested);

  if (!file.startsWith(ROOT + path.sep) && file !== path.join(ROOT, "index.html")) {
    return respond(res, 403, { "Content-Type": "text/plain; charset=utf-8" }, "Forbidden");
  }

  fs.readFile(file, (error, data) => {
    if (error) {
      return respond(res, 404, { "Content-Type": "text/plain; charset=utf-8" }, "Not Found");
    }

    const headers = {
      "Content-Type": TYPES[path.extname(file)] || "application/octet-stream"
    };

    if (req.method === "HEAD") {
      return respond(res, 200, headers, "");
    }

    respond(res, 200, headers, data);
  });
});

server.listen(PORT, "127.0.0.1", () => {
  console.log("Wallet server running:");
  console.log(`http://127.0.0.1:${PORT}`);
});
