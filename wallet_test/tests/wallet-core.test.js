"use strict";

const assert = require("node:assert/strict");

const {
  createRecoveryPhrase,
  validatePhrase,
  derivePublicAccounts,
  deriveAccountSet
} = require("../core/wallet-core");

const phrase =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

(async () => {
  console.log("===== WALLET CORE TESTS =====");

  const generated = createRecoveryPhrase();

  assert.equal(validatePhrase(generated), true);
  console.log("Generate valid recovery phrase: PASS");

  assert.equal(validatePhrase(phrase), true);
  console.log("Validate known recovery phrase: PASS");

  assert.throws(
    () => validatePhrase("invalid phrase"),
    /Invalid recovery phrase/
  );
  console.log("Reject invalid recovery phrase: PASS");

  const account = derivePublicAccounts(phrase, 0);

  assert.equal(
    account.BSC.address,
    "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
  );

  assert.equal(
    account.TRON.address,
    "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH"
  );

  console.log("BSC address vector: PASS");
  console.log("TRON address vector: PASS");

  assert.equal(account.index, 0);
  console.log("Account index: PASS");

  const accounts = deriveAccountSet(phrase, 3);

  assert.equal(accounts.length, 3);

  assert.equal(
    new Set(accounts.map(x => x.BSC.address)).size,
    3
  );

  assert.equal(
    new Set(accounts.map(x => x.TRON.address)).size,
    3
  );

  console.log("Three unique BSC accounts: PASS");
  console.log("Three unique TRON accounts: PASS");

  assert.throws(
    () => derivePublicAccounts(phrase, -1),
    /Invalid account index/
  );

  assert.throws(
    () => derivePublicAccounts(phrase, 0x80000000),
    /Invalid account index/
  );

  console.log("Account index boundaries: PASS");

  assert.throws(
    () => deriveAccountSet(phrase, 0),
    /Invalid account count/
  );

  console.log("Account count validation: PASS");

  assert.equal(
    Object.hasOwn(account.BSC, "privateKey"),
    false
  );

  assert.equal(
    Object.hasOwn(account.TRON, "privateKey"),
    false
  );

  console.log("No private keys in public result: PASS");

  console.log("==============================");
  console.log("ALL WALLET CORE TESTS PASSED");
})().catch(error => {
  console.error("TEST FAILURE:", error.message);
  process.exitCode = 1;
});
