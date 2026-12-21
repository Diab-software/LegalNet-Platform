"use strict";

const VERSION = 1;
const ITERATIONS = 600000;
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const MAX_PAYLOAD_BYTES = 1024 * 1024;

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

function getCrypto() {
  const c = globalThis.crypto;

  if (!c || !c.subtle || !c.getRandomValues) {
    throw new Error("Web Crypto API is unavailable");
  }

  return c;
}

function toBase64Url(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function fromBase64Url(value) {
  if (
    typeof value !== "string" ||
    !/^[A-Za-z0-9_-]+$/.test(value)
  ) {
    throw new Error("Invalid encoded data");
  }

  const base64 = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const binary = atob(
    base64 + "=".repeat((4 - base64.length % 4) % 4)
  );

  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  if (toBase64Url(bytes) !== value) {
    throw new Error("Invalid encoded data");
  }

  return bytes;
}

function validatePassword(password) {
  if (
    typeof password !== "string" ||
    password.length === 0 ||
    encoder.encode(password).length > 1024
  ) {
    throw new Error("Invalid password");
  }
}

async function deriveEncryptionKey(password, salt) {
  const c = getCrypto();

  const material = await c.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  return c.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: ITERATIONS,
      hash: "SHA-256"
    },
    material,
    {
      name: "AES-GCM",
      length: 256
    },
    false,
    ["encrypt", "decrypt"]
  );
}

function makeAAD() {
  return encoder.encode(
    `LEGALNET-VAULT|${VERSION}|PBKDF2-SHA256|${ITERATIONS}|AES-256-GCM`
  );
}

async function encryptVault(payload, password) {
  validatePassword(password);

  if (
    payload === null ||
    typeof payload !== "object" ||
    Array.isArray(payload)
  ) {
    throw new Error("Vault payload must be an object");
  }

  const c = getCrypto();
  const plaintext = encoder.encode(JSON.stringify(payload));

  if (plaintext.length > MAX_PAYLOAD_BYTES) {
    throw new Error("Vault payload is too large");
  }

  const salt = c.getRandomValues(
    new Uint8Array(SALT_LENGTH)
  );

  const iv = c.getRandomValues(
    new Uint8Array(IV_LENGTH)
  );

  const key = await deriveEncryptionKey(password, salt);

  const ciphertext = await c.subtle.encrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: makeAAD(),
      tagLength: 128
    },
    key,
    plaintext
  );

  return Object.freeze({
    version: VERSION,
    kdf: "PBKDF2-SHA256",
    iterations: ITERATIONS,
    cipher: "AES-256-GCM",
    salt: toBase64Url(salt),
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(new Uint8Array(ciphertext))
  });
}

async function decryptVault(envelope, password) {
  try {
    validatePassword(password);

    if (
      !envelope ||
      typeof envelope !== "object" ||
      envelope.version !== VERSION ||
      envelope.kdf !== "PBKDF2-SHA256" ||
      envelope.iterations !== ITERATIONS ||
      envelope.cipher !== "AES-256-GCM"
    ) {
      throw new Error("Invalid vault format");
    }

    const salt = fromBase64Url(envelope.salt);
    const iv = fromBase64Url(envelope.iv);
    const ciphertext = fromBase64Url(envelope.ciphertext);

    if (
      salt.length !== SALT_LENGTH ||
      iv.length !== IV_LENGTH ||
      ciphertext.length < 16 ||
      ciphertext.length > MAX_PAYLOAD_BYTES + 16
    ) {
      throw new Error("Invalid vault data");
    }

    const key = await deriveEncryptionKey(password, salt);

    const plaintext = await getCrypto().subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: makeAAD(),
        tagLength: 128
      },
      key,
      ciphertext
    );

    const payload = JSON.parse(
      decoder.decode(plaintext)
    );

    if (
      payload === null ||
      typeof payload !== "object" ||
      Array.isArray(payload)
    ) {
      throw new Error("Invalid vault payload");
    }

    return payload;
  } catch {
    throw new Error("Unable to decrypt vault: invalid password or corrupted data");
  }
}

module.exports = {
  encryptVault,
  decryptVault
};
