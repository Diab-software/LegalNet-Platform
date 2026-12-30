"use strict";

const {
  createWallet,
  unlockWallet,
  extendWallet
} = require("../../core/wallet-service");

const { createIndexedDBVaultStore } =
  require("../../core/indexeddb-vault-store");

const { decryptVault } =
  require("../../core/vault-crypto");

const { HDNodeWallet, getAddress } = require("ethers");

const { readAllBalances } =
  require("../../core/balance-reader");

const { prepareNetworkTransfer } =
  require("../../core/network-transfer");

const {
  signVaultTransaction,
  signWalletLinkMessage
} = require("../../core/wallet-signing");

const { broadcastSignedTransaction } =
  require("../../core/network-broadcast");

const store = createIndexedDBVaultStore();

const $ = id => document.getElementById(id);

const panels = [
  "welcome",
  "createPanel",
  "recoveryPanel",
  "unlockPanel",
  "dashboard"
];

let pendingWallet = null;
let activeWallet = null;
let selectedAccountIndex = 0;
let selectedWalletId = null;
let savedWallets = [];

// LegalNet wallet-link integration state.
let legalNetParentReady = false;
let walletLinkRequestId = null;
let walletLinkBusy = false;

let walletLinkStage = null;
let walletLinkContext = null;

function sendWalletLinkMessage(data) {
  if (!legalNetParentReady || window.parent === window) return;
  window.parent.postMessage(data, window.location.origin);
}

function isCurrentWalletLinkRequest(requestId) {
  return (
    walletLinkBusy &&
    walletLinkRequestId === requestId &&
    walletLinkContext &&
    activeWallet &&
    selectedWalletId === walletLinkContext.walletId &&
    selectedAccountIndex === walletLinkContext.accountIndex
  );
}

function finishWalletLinkRequest(messageText = "") {
  walletLinkRequestId = null;
  walletLinkBusy = false;
  walletLinkStage = null;
  walletLinkContext = null;
  $("walletLinkPassword").value = "";
  $("walletLinkMessage").textContent = messageText;
  $("linkLegalNetWallet").disabled =
    !legalNetParentReady || !activeWallet;
}

function cancelWalletLink(messageText = "") {
  const requestId = walletLinkRequestId;

  if (requestId && legalNetParentReady) {
    sendWalletLinkMessage({
      type: "LEGALNET_WALLET_CANCEL",
      requestId
    });
  }

  finishWalletLinkRequest(messageText);
}


function updateWalletLinkUI() {
  const network = $("walletLinkNetwork").value;
  const account = activeWallet?.accounts?.[selectedAccountIndex];

  $("walletLinkAddress").textContent =
    account?.[network]?.address || "—";

  $("linkLegalNetWallet").disabled =
    !legalNetParentReady ||
    !activeWallet ||
    (walletLinkBusy && walletLinkStage !== "awaiting_password");
}

async function beginWalletLink() {
  if (walletLinkStage === "awaiting_password") {
    await signPendingWalletLink();
    return;
  }

  if (
    !legalNetParentReady ||
    !activeWallet ||
    walletLinkBusy ||
    !selectedWalletId
  ) return;

  const network = $("walletLinkNetwork").value;
  if (!["BSC", "TRON"].includes(network)) return;

  const accountIndex = selectedAccountIndex;
  const address =
    activeWallet.accounts?.[accountIndex]?.[network]?.address;

  if (!address) {
    $("walletLinkMessage").textContent =
      "تعذر تحديد عنوان الحساب لهذه الشبكة.";
    return;
  }

  if (
    network === "BSC"
      ? !/^0x[a-fA-F0-9]{40}$/.test(address)
      : !/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(address)
  ) {
    $("walletLinkMessage").textContent =
      "صيغة عنوان المحفظة غير صالحة.";
    return;
  }

  const requestId = crypto.randomUUID();

  walletLinkRequestId = requestId;
  walletLinkBusy = true;
  walletLinkStage = "grant";

  walletLinkContext = {
    network,
    address,
    accountIndex,
    walletId: selectedWalletId,
    challenge: null
  };

  $("walletLinkPassword").value = "";
  $("walletLinkMessage").textContent =
    "بانتظار تصريح الربط من LegalNet...";
  updateWalletLinkUI();

  sendWalletLinkMessage({
    type: "LEGALNET_WALLET_REQUEST_GRANT",
    requestId,
    network,
    address,
    accountIndex
  });
}

async function signPendingWalletLink() {
  const requestId = walletLinkRequestId;
  if (!requestId || !isCurrentWalletLinkRequest(requestId)) return;

  const expected = walletLinkContext;
  const challenge = expected.challenge;
  const passwordInput = $("walletLinkPassword");
  let secret = passwordInput.value;

  passwordInput.value = "";

  if (!secret) {
    $("walletLinkMessage").textContent =
      "أدخل كلمة مرور المحفظة أولاً.";
    return;
  }

  walletLinkStage = "signing";
  updateWalletLinkUI();

  try {
    const vault = expected.walletId === "legacy-default"
      ? await store.load()
      : await store.loadById(expected.walletId);

    if (!isCurrentWalletLinkRequest(requestId)) return;
    if (!vault) throw new Error("تعذر تحميل الخزنة المشفرة.");

    const signed = await signWalletLinkMessage(
      vault,
      secret,
      {
        network: expected.network,
        accountIndex: expected.accountIndex,
        expectedAddress: expected.address,
        message: challenge.message
      }
    );

    secret = "";

    if (!isCurrentWalletLinkRequest(requestId)) return;

    if (
      signed.network !== expected.network ||
      signed.accountIndex !== expected.accountIndex ||
      typeof signed.address !== "string" ||
      (
        expected.network === "BSC"
          ? signed.address.toLowerCase() !== expected.address.toLowerCase()
          : signed.address !== expected.address
      ) ||
      !/^0x[a-fA-F0-9]{130}$/.test(signed.signature)
    ) {
      throw new Error("التوقيع الناتج لا يطابق الحساب المحدد.");
    }

    walletLinkStage = "verify";
    $("walletLinkMessage").textContent =
      "اكتمل التوقيع المحلي؛ جارٍ التحقق عبر LegalNet...";

    sendWalletLinkMessage({
      type: "LEGALNET_WALLET_VERIFY",
      requestId,
      challengeId: challenge.challenge_id,
      signature: signed.signature
    });

  } catch (error) {
    if (isCurrentWalletLinkRequest(requestId)) {
      cancelWalletLink(
        error?.message || "فشلت عملية التوقيع."
      );
    }
  } finally {
    secret = "";
    $("walletLinkPassword").value = "";
  }
}

$("linkLegalNetWallet").addEventListener("click", beginWalletLink);

$("walletLinkNetwork").addEventListener("change", () => {
  if (walletLinkBusy) {
    cancelWalletLink("تم تغيير الشبكة؛ أُلغيت عملية الربط السابقة.");
  }
  updateWalletLinkUI();
});

window.addEventListener("message", async event => {
  if (
    event.origin !== window.location.origin ||
    event.source !== window.parent ||
    !event.data ||
    typeof event.data !== "object" ||
    Array.isArray(event.data)
  ) return;

  const data = event.data;

  if (data.type === "LEGALNET_PARENT_READY") {
    legalNetParentReady = true;
    updateWalletLinkUI();
    return;
  }

  if (
    data.type === "LEGALNET_WALLET_ERROR" &&
    data.requestId === walletLinkRequestId
  ) {
    finishWalletLinkRequest(
      typeof data.message === "string"
        ? data.message
        : "تعذرت عملية ربط المحفظة."
    );
    return;
  }

  if (
    data.type === "LEGALNET_WALLET_RESULT" &&
    data.requestId === walletLinkRequestId
  ) {
    const result = data.result;
    const expected = walletLinkContext;

    if (
      !expected ||
      !result ||
      result.verified !== true ||
      result.network_code !== expected.network ||
      String(result.chain_id) !==
        (expected.network === "BSC" ? "56" : "mainnet") ||
      result.account_index !== expected.accountIndex ||
      typeof result.address !== "string" ||
      (
        expected.network === "BSC"
          ? result.address.toLowerCase() !== expected.address.toLowerCase()
          : result.address !== expected.address
      )
    ) {
      finishWalletLinkRequest(
        "نتيجة الربط غير مطابقة للطلب؛ يرجى التحقق مجدداً."
      );
      return;
    }

    finishWalletLinkRequest(
      "تم إثبات ملكية العنوان وربطه بحساب LegalNet بنجاح."
    );
    return;
  }

  if (
    data.type !== "LEGALNET_WALLET_GRANT" ||
    data.requestId !== walletLinkRequestId ||
    walletLinkStage !== "grant" ||
    typeof data.grantToken !== "string" ||
    data.grantToken.length < 20 ||
    data.grantToken.length > 200
  ) return;

  const requestId = data.requestId;
  const expected = { ...walletLinkContext };

  walletLinkStage = "challenge";

  $("walletLinkMessage").textContent =
    "تم استلام التصريح؛ جارٍ إنشاء تحدي إثبات الملكية...";

  try {
    const response = await fetch("/api/wallet/link/challenge", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        grant_token: data.grantToken,
        network_code: expected.network,
        address: expected.address,
        account_index: expected.accountIndex
      })
    });

    const challenge = await response.json().catch(() => ({}));

    if (!isCurrentWalletLinkRequest(requestId)) return;

    if (!response.ok) {
      throw new Error(
        challenge.detail || "تعذر إنشاء تحدي إثبات الملكية."
      );
    }

    const expiry = Date.parse(challenge.expires_at);

    if (
      typeof challenge.challenge_id !== "string" ||
      !/^[0-9a-f-]{36}$/i.test(challenge.challenge_id) ||
      typeof challenge.message !== "string" ||
      challenge.message.length < 1 ||
      challenge.message.length > 2048 ||
      challenge.network_code !== expected.network ||
      String(challenge.chain_id) !==
        (expected.network === "BSC" ? "56" : "mainnet") ||
      typeof challenge.address !== "string" ||
      (
        expected.network === "BSC"
          ? challenge.address.toLowerCase() !== expected.address.toLowerCase()
          : challenge.address !== expected.address
      ) ||
      !Number.isFinite(expiry) ||
      expiry <= Date.now()
    ) {
      throw new Error("بيانات تحدي إثبات الملكية غير صالحة.");
    }

    if (!isCurrentWalletLinkRequest(requestId)) return;

    walletLinkContext.challenge = challenge;
    walletLinkStage = "awaiting_password";

    $("walletLinkMessage").textContent =
      "وصل تحدي إثبات الملكية. أدخل كلمة مرور المحفظة ثم اضغط زر الربط للتوقيع محلياً.";

    updateWalletLinkUI();

  } catch (error) {
    if (isCurrentWalletLinkRequest(requestId)) {
      cancelWalletLink(
        error?.message || "فشل إنشاء تحدي إثبات الملكية."
      );
    }
  }
});

if (window.parent !== window) {
  window.parent.postMessage(
    { type: "LEGALNET_WALLET_READY" },
    window.location.origin
  );
}

let balanceRequestId = 0;

function clearBalances() {
  balanceRequestId++;
  $("bnbBalance").textContent = "—";
  $("bscUsdBalance").textContent = "—";
  $("trxBalance").textContent = "—";
  $("usdtTrcBalance").textContent = "—";
  $("balanceUpdatedAt").textContent = "لم يتم التحديث بعد";
  $("balanceMessage").textContent = "";
  $("refreshBalances").disabled = false;
}

async function refreshBalances() {
  if (!activeWallet || !activeWallet.accounts.length) return;

  const requestId = ++balanceRequestId;
  const accountIndex = selectedAccountIndex;
  const account = activeWallet.accounts[accountIndex];
  const button = $("refreshBalances");

  button.disabled = true;
  $("balanceMessage").textContent = "جارٍ قراءة الأرصدة...";

  try {
    const result = await readAllBalances(account);

    if (
      requestId !== balanceRequestId ||
      !activeWallet ||
      selectedAccountIndex !== accountIndex
    ) return;

    $("bnbBalance").textContent = result.bsc?.BNB ?? "—";
    $("bscUsdBalance").textContent = result.bsc?.BSC_USD ?? "—";
    $("trxBalance").textContent = result.tron?.TRX ?? "—";
    $("usdtTrcBalance").textContent = result.tron?.USDT_TRC20 ?? "—";

    $("balanceUpdatedAt").textContent =
      "آخر محاولة تحديث: " + new Date(result.updatedAt).toLocaleString("ar");

    const networkMessages = [];

    if (result.errors?.bsc) {
      networkMessages.push("BSC: " + result.errors.bsc);
    } else {
      networkMessages.push("BSC: تم تحديث الأرصدة بنجاح");
    }

    if (result.errors?.tron) {
      networkMessages.push("TRON: " + result.errors.tron);
    } else if (result.tron?.accountStatus === "not_activated") {
      networkMessages.push("TRON: الحساب غير مفعّل على الشبكة");
    } else {
      networkMessages.push("TRON: تم تحديث الأرصدة بنجاح");
    }

    $("balanceMessage").textContent = networkMessages.join(" | ");
  } catch (error) {
    if (requestId !== balanceRequestId) return;
    console.error("BALANCE READER ERROR:", error);
    $("balanceMessage").textContent =
      "خطأ تقني: " + (error?.message || "خطأ غير معروف");
  } finally {
    if (requestId === balanceRequestId) button.disabled = false;
  }
}

function showPanel(id) {
  for (const panel of panels) {
    $(panel).classList.toggle("hidden", panel !== id);
  }
}

function message(text) {
  $("message").textContent = text || "";
}

function setStatus(text) {
  $("status").textContent = text;
}

function clearPasswords() {
  $("newPassword").value = "";
  $("confirmPassword").value = "";
  $("unlockPassword").value = "";
}

function clearActiveWallet() {
  activeWallet = null;
  cancelWalletLink("تم إلغاء عملية الربط.");
  pendingWallet = null;
  selectedWalletId = null;
  selectedAccountIndex = 0;
  clearTransferState();

  $("accountSelect").replaceChildren();
  $("recoveryPhrase").replaceChildren();
  $("bscAddress").textContent = "";
  $("tronAddress").textContent = "";
  updateWalletLinkUI();
  clearBalances();

  $("writtenDown").checked = false;
  $("understandPhrase").checked = false;
  $("confirmRecovery").disabled = true;

  clearPasswords();
}

function renderSelectedAccount() {
  if (!activeWallet || !activeWallet.accounts.length) {
    return;
  }

  const account = activeWallet.accounts[selectedAccountIndex];

  $("bscAddress").textContent = account.BSC.address;
  $("tronAddress").textContent = account.TRON.address;

  $("accountSelect").value = String(selectedAccountIndex);
  updateWalletLinkUI();
}

function displayWallet(wallet) {
  cancelWalletLink("تم تغيير المحفظة؛ أُلغيت عملية الربط السابقة.");
  clearTransferState();
  activeWallet = { accounts: wallet.accounts };
  selectedAccountIndex = 0;

  const selector = $("accountSelect");
  selector.replaceChildren();

  wallet.accounts.forEach((account, index) => {
    const option = document.createElement("option");
    option.value = String(index);
    option.textContent = `الحساب ${index + 1}`;
    selector.appendChild(option);
  });

  renderSelectedAccount();

  setStatus(`المحفظة مفتوحة — ${wallet.accounts.length} حساب`);
  showPanel("dashboard");
  message("");
  refreshBalances();
}

$("accountSelect").addEventListener("change", () => {
  const index = Number($("accountSelect").value);

  if (
    !activeWallet ||
    !Number.isSafeInteger(index) ||
    index < 0 ||
    index >= activeWallet.accounts.length
  ) {
    return;
  }

  cancelWalletLink("تغير الحساب المحدد؛ أُلغيت عملية الربط السابقة.");
  selectedAccountIndex = index;
  renderSelectedAccount();
  clearBalances();
  refreshBalances();
  message(`تم اختيار الحساب ${index + 1}`);
});

$("refreshBalances").addEventListener("click", refreshBalances);

$("showCreate").addEventListener("click", () => {
  message("");
  showPanel("createPanel");
});

async function refreshSavedWallets() {
  savedWallets = await store.list();

  const selector = $("savedWalletSelect");
  selector.replaceChildren();

  savedWallets.forEach((item, index) => {
    const option = document.createElement("option");
    option.value = item.id;

    option.textContent = item.name || (
      item.id === "legacy-default"
        ? "المحفظة القديمة"
        : `المحفظة ${index + 1}`
    );

    selector.appendChild(option);
  });

  return savedWallets.length;
}

function updateWalletNameInput() {
  const walletId = $("savedWalletSelect").value;
  const wallet = savedWallets.find(item => item.id === walletId);
  $("walletNameInput").value = wallet?.name || "";
}

$("savedWalletSelect").addEventListener("change", updateWalletNameInput);

$("renameWallet").addEventListener("click", async () => {
  message("");

  const walletId = $("savedWalletSelect").value;
  const walletName = $("walletNameInput").value.trim();

  if (!savedWallets.some(item => item.id === walletId)) {
    message("اختر محفظة أولاً.");
    return;
  }

  if (walletName.length < 1 || walletName.length > 40) {
    message("اسم المحفظة يجب أن يكون بين 1 و40 محرفاً.");
    return;
  }

  const button = $("renameWallet");
  button.disabled = true;

  try {
    await store.rename(walletId, walletName);
    await refreshSavedWallets();
    $("savedWalletSelect").value = walletId;
    updateWalletNameInput();
    message("تم حفظ اسم المحفظة بنجاح.");
  } catch (error) {
    console.error("WALLET RENAME ERROR:", error);
    message("تعذر تغيير اسم المحفظة.");
  } finally {
    button.disabled = false;
  }
});

$("showUnlock").addEventListener("click", async () => {
  message("");

  try {
    const count = await refreshSavedWallets();

    if (!count) {
      message("لا توجد محافظ محفوظة على هذا الجهاز.");
      return;
    }

    showPanel("unlockPanel");
    updateWalletNameInput();
  } catch (error) {
    console.error("WALLET LIST ERROR:", error);
    message("تعذر قراءة قائمة المحافظ.");
  }
});

for (const button of document.querySelectorAll(".back")) {
  button.addEventListener("click", () => {
    clearActiveWallet();
    message("");
    showPanel("welcome");
  });
}

$("createWallet").addEventListener("click", async () => {
  message("");

  const password = $("newPassword").value;
  const confirmation = $("confirmPassword").value;
  const accountCount = Number($("accountCount").value);
  const walletName = $("walletName").value.trim();

  if (walletName.length < 1 || walletName.length > 40) {
    message("أدخل اسم المحفظة، بحد أقصى 40 محرفاً.");
    return;
  }

  if (
    !Number.isSafeInteger(accountCount) ||
    accountCount < 1 ||
    accountCount > 100
  ) {
    message("عدد الحسابات يجب أن يكون بين 1 و100.");
    return;
  }

  if (password.length < 12) {
    message("استخدم كلمة مرور لا تقل عن 12 محرفاً.");
    return;
  }

  if (password !== confirmation) {
    message("كلمتا المرور غير متطابقتين.");
    return;
  }

  const button = $("createWallet");
  button.disabled = true;

  try {
    pendingWallet = await createWallet(password, accountCount);
    pendingWallet = {
    ...pendingWallet,
    name: walletName
  };

    const words = pendingWallet.recoveryPhrase.split(" ");
    const container = $("recoveryPhrase");

    container.replaceChildren();

    words.forEach((word, index) => {
      const item = document.createElement("div");
      item.className = "word";
      item.textContent = `${index + 1}. ${word}`;
      container.appendChild(item);
    });

    clearPasswords();
    showPanel("recoveryPanel");
    setStatus("بانتظار تأكيد الاسترداد");
  } catch (error) {
    console.error("WALLET CREATION ERROR:", error);
    message(
      "خطأ إنشاء المحفظة:\n" +
      (error.stack || error.message)
    );
  } finally {
    button.disabled = false;
  }
});

function updateRecoveryConfirmation() {
  $("confirmRecovery").disabled = !(
    $("writtenDown").checked &&
    $("understandPhrase").checked
  );
}

$("writtenDown").addEventListener("change", updateRecoveryConfirmation);
$("understandPhrase").addEventListener("change", updateRecoveryConfirmation);

$("confirmRecovery").addEventListener("click", async () => {
  if (!pendingWallet) {
    message("لا توجد محفظة بانتظار التأكيد.");
    return;
  }

  const button = $("confirmRecovery");
  button.disabled = true;

  try {
    const walletId = globalThis.crypto.randomUUID();

    await store.saveAs(walletId, pendingWallet.vault);
    await store.rename(walletId, pendingWallet.name);

    const wallet = {
      recoveryPhrase: pendingWallet.recoveryPhrase,
      accounts: pendingWallet.accounts
    };

    selectedWalletId = walletId;
    pendingWallet = null;
    $("recoveryPhrase").replaceChildren();

    displayWallet(wallet);
  } catch {
    message("تعذر حفظ المحفظة. لم يتم تأكيد الإنشاء.");
    button.disabled = false;
  }
});

$("unlockWallet").addEventListener("click", async () => {
  message("");

  const button = $("unlockWallet");
  button.disabled = true;

  try {
    const walletId = $("savedWalletSelect").value;

    if (!savedWallets.some(item => item.id === walletId)) {
      throw new Error("No wallet selected");
    }

    const vault = walletId === "legacy-default"
      ? await store.load()
      : await store.loadById(walletId);

    if (!vault) {
      throw new Error("No wallet");
    }

    const wallet = await unlockWallet(
      vault,
      $("unlockPassword").value
    );

    selectedWalletId = walletId;
    clearPasswords();
    displayWallet(wallet);
  } catch (error) {
    console.error("WALLET UNLOCK ERROR:", error);
    $("unlockPassword").value = "";
    message(
      "تعذر فتح المحفظة:\n" +
      (error.stack || error.message || "خطأ غير معروف")
    );
  } finally {
    button.disabled = false;
  }
});

$("lockWallet").addEventListener("click", () => {
  clearActiveWallet();
  setStatus("المحفظة مقفلة");
  showPanel("welcome");
  message("تم قفل واجهة المحفظة.");
});


function clearBscPrivateKeyView() {
  const field = $("bscPrivateKeyValue");
  if (field) {
    field.value = "";
    field.type = "password";
  }
  if ($("bscPrivateKeyPassword")) {
    $("bscPrivateKeyPassword").value = "";
  }
  if ($("bscPrivateKeyMessage")) {
    $("bscPrivateKeyMessage").textContent = "";
  }
  if ($("toggleBscPrivateKey")) {
    $("toggleBscPrivateKey").textContent = "إظهار";
  }
}

$("openBscKeyDialog").addEventListener("click", () => {
  if (!activeWallet || !selectedWalletId) {
    message("افتح المحفظة أولاً، ثم حاول عرض المفتاح.");
    return;
  }
  clearBscPrivateKeyView();
  $("bscPrivateKeyDialog").showModal();
});

$("closeBscKeyDialog").addEventListener("click", () => {
  $("bscPrivateKeyDialog").close();
});

$("bscPrivateKeyDialog").addEventListener("close", clearBscPrivateKeyView);

$("toggleBscPrivateKey").addEventListener("click", () => {
  const field = $("bscPrivateKeyValue");
  if (!field.value) return;
  field.type = field.type === "password" ? "text" : "password";
  $("toggleBscPrivateKey").textContent =
    field.type === "text" ? "إخفاء" : "إظهار";
});

$("revealBscPrivateKey").addEventListener("click", async () => {
  const button = $("revealBscPrivateKey");
  const passwordInput = $("bscPrivateKeyPassword");
  const status = $("bscPrivateKeyMessage");
  const password = passwordInput.value;

  clearBscPrivateKeyView();
  status.textContent = "";

  if (!activeWallet || !selectedWalletId) {
    status.textContent = "افتح المحفظة أولاً.";
    return;
  }

  if (!password) {
    status.textContent = "أدخل كلمة مرور المحفظة.";
    return;
  }

  button.disabled = true;
  let payload = null;
  let derivedWallet = null;
  let privateKey = null;

  try {
    const walletId = selectedWalletId;
    const accountIndex = selectedAccountIndex;
    const expectedAddress =
      activeWallet.accounts[accountIndex]?.BSC?.address;

    if (!expectedAddress) {
      throw new Error("الحساب المحدد غير صالح.");
    }

    const vault = walletId === "legacy-default"
      ? await store.load()
      : await store.loadById(walletId);

    if (!vault) {
      throw new Error("تعذر العثور على الخزنة.");
    }

    payload = await decryptVault(vault, password);

    if (
      !payload ||
      payload.format !== "LEGALNET-WALLET" ||
      payload.version !== 1 ||
      typeof payload.recoveryPhrase !== "string" ||
      !Number.isSafeInteger(payload.accountCount) ||
      accountIndex < 0 ||
      accountIndex >= payload.accountCount
    ) {
      throw new Error("بيانات المحفظة غير صالحة.");
    }

    const path = `m/44'/60'/0'/0/${accountIndex}`;
    derivedWallet = HDNodeWallet.fromPhrase(
      payload.recoveryPhrase,
      "",
      path
    );

    if (
      getAddress(derivedWallet.address) !== getAddress(expectedAddress)
    ) {
      throw new Error("العنوان المشتق لا يطابق الحساب المحدد.");
    }

    privateKey = derivedWallet.privateKey;

    if (!/^0x[0-9a-fA-F]{64}$/.test(privateKey)) {
      throw new Error("تعذر التحقق من المفتاح المشتق.");
    }

    $("bscPrivateKeyValue").value = privateKey;
    $("bscPrivateKeyValue").type = "text";
    $("toggleBscPrivateKey").textContent = "إخفاء";
    status.textContent =
      "تم التحقق من العنوان. المفتاح ظاهر على هذا الجهاز فقط.";

  } catch (error) {
    status.textContent =
      error?.message === "الحساب المحدد غير صالح." ||
      error?.message === "العنوان المشتق لا يطابق الحساب المحدد." ||
      error?.message === "تعذر التحقق من المفتاح المشتق."
        ? error.message
        : "فشل التحقق. تأكد من كلمة المرور والمحفظة المختارة.";
  } finally {
    if (payload && typeof payload === "object") {
      payload.recoveryPhrase = "";
    }
    payload = null;
    derivedWallet = null;
    privateKey = null;
    passwordInput.value = "";
    button.disabled = false;
  }
});

$("openExtendWallet").addEventListener("click", () => {
  if (!activeWallet) return;

  $("extendAccountCount").value =
    String(Math.min(activeWallet.accounts.length + 1, 100));
  $("extendPassword").value = "";
  $("extendMessage").textContent = "";
  $("extendWalletDialog").showModal();
});

$("closeExtendWallet").addEventListener("click", () => {
  $("extendWalletDialog").close();
  $("extendPassword").value = "";
  $("extendMessage").textContent = "";
});

$("extendWallet").addEventListener("click", async () => {
  const button = $("extendWallet");
  const passwordInput = $("extendPassword");
  const status = $("extendMessage");

  status.textContent = "";

  if (!activeWallet || !selectedWalletId) {
    status.textContent = "لا توجد محفظة مفتوحة.";
    return;
  }

  const newCount = Number($("extendAccountCount").value);
  const currentCount = activeWallet.accounts.length;
  const password = passwordInput.value;

  if (
    !Number.isSafeInteger(newCount) ||
    newCount <= currentCount ||
    newCount > 100
  ) {
    status.textContent =
      `أدخل عدداً أكبر من ${currentCount} ولا يتجاوز 100.`;
    passwordInput.value = "";
    return;
  }

  if (!password) {
    status.textContent = "أدخل كلمة مرور المحفظة.";
    return;
  }

  button.disabled = true;
  status.textContent = "جارٍ توسيع المحفظة وحفظها...";

  try {
    const vault = selectedWalletId === "legacy-default"
      ? await store.load()
      : await store.loadById(selectedWalletId);

    if (!vault) {
      throw new Error("Wallet storage not found");
    }

    const result = await extendWallet(
      vault,
      password,
      newCount
    );

    if (selectedWalletId === "legacy-default") {
      await store.save(result.vault);
    } else {
      await store.saveAs(selectedWalletId, result.vault);
    }

    const previousIndex = selectedAccountIndex;

    activeWallet = {
      ...activeWallet,
      accounts: result.accounts
    };

    const selector = $("accountSelect");
    selector.replaceChildren();

    activeWallet.accounts.forEach((account, index) => {
      const option = document.createElement("option");
      option.value = String(index);
      option.textContent = `الحساب ${index + 1}`;
      selector.appendChild(option);
    });

    selectedAccountIndex = previousIndex;
    renderSelectedAccount();
    clearBalances();
    refreshBalances();

    $("extendAccountCount").value = String(newCount);
    $("extendWalletDialog").close();
    status.textContent = "";

    message(
      `تمت إضافة ${newCount - currentCount} حسابات بنجاح. أصبح المجموع ${newCount}.`
    );

    setStatus(`المحفظة مفتوحة — ${newCount} حساب`);
  } catch (error) {
    console.error("WALLET EXTENSION ERROR:", error);
    status.textContent =
      "سبب الخطأ: " + (error?.message || "خطأ غير معروف");
  } finally {
    passwordInput.value = "";
    button.disabled = false;
  }
});


$("exportBackup").addEventListener("click", async () => {
  const button = $("exportBackup");
  button.disabled = true;

  try {
    const backup = await store.exportAll();

    if (!backup.wallets.length) {
      message("لا توجد محافظ محفوظة لتصديرها.");
      return;
    }

    const blob = new Blob(
      [JSON.stringify(backup, null, 2)],
      { type: "application/json;charset=utf-8" }
    );

    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `legalnet-wallet-backup-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();

    setTimeout(() => URL.revokeObjectURL(url), 1000);
    message(`تم تصدير ${backup.wallets.length} محفظة. احتفظ بالملف في مكان آمن.`);
  } catch (error) {
    console.error("BACKUP EXPORT ERROR:", error);
    message("تعذر تصدير النسخة الاحتياطية.");
  } finally {
    button.disabled = false;
  }
});

$("importBackup").addEventListener("click", () => {
  $("backupFile").click();
});

$("backupFile").addEventListener("change", async event => {
  const file = event.target.files?.[0];
  event.target.value = "";

  if (!file) return;

  if (file.size === 0 || file.size > 5 * 1024 * 1024) {
    message("حجم الملف غير مقبول. الحد الأقصى 5 ميغابايت.");
    return;
  }

  const button = $("importBackup");

  try {
    const backup = JSON.parse(await file.text());
    const count = Array.isArray(backup?.wallets) ? backup.wallets.length : 0;

    if (!count || count > 100) {
      message("ملف النسخة الاحتياطية غير صالح.");
      return;
    }

    if (!confirm(
      `الملف يحتوي على ${count} محفظة. لن تُستبدل أي محفظة موجودة. هل تريد الاستيراد؟`
    )) return;

    button.disabled = true;

    const result = await store.importAll(backup);
    const total = await refreshSavedWallets();

    setStatus(`توجد ${total} محفظة محفوظة`);
    message(`تم استيراد ${result.imported} محفظة بنجاح.`);
  } catch (error) {
    console.error("BACKUP IMPORT ERROR:", error);

    if ((error?.message || "").startsWith("Wallet ID conflict:")) {
      message("توجد محفظة بالمعرّف نفسه. لم يتم استبدال أي بيانات.");
    } else {
      message("فشل الاستيراد. الملف غير صالح أو تعذرت قراءته.");
    }
  } finally {
    button.disabled = false;
  }
});

document.querySelectorAll(".copy").forEach(button => {
  button.addEventListener("click", async () => {
    const value = $(button.dataset.copy).textContent;

    try {
      await navigator.clipboard.writeText(value);
      message("تم نسخ العنوان.");
    } catch {
      message("تعذر النسخ. يمكنك تحديد العنوان ونسخه يدوياً.");
    }
  });
});


// Transfer preparation and local signing.
// Broadcasting remains disabled until the broadcast path is audited.

let preparedTransfer = null;
let preparedContext = null;
let signedTransfer = null;
let transferBusy = false;

const transferDecimals = {
  BNB: 18,
  BSC_USD: 18,
  TRX: 6,
  USDT: 6
};

function transferMessage(text) {
  $("transferMessage").textContent = text || "";
}

function clearTransferState() {
  preparedTransfer = null;
  preparedContext = null;
  signedTransfer = null;

  $("transferDetails").hidden = true;
  $("transferDetails").textContent = "";
  $("transferPassword").value = "";
  $("transferPassword").disabled = true;
  $("signTransfer").disabled = true;
  $("broadcastTransfer").disabled = true;

  transferMessage("");
}

function formatTransferUnits(value, decimals) {
  const amount = BigInt(value);
  const base = 10n ** BigInt(decimals);
  const whole = amount / base;
  const fraction = (amount % base).toString().padStart(decimals, "0")
    .replace(/0+$/, "");

  return fraction ? `${whole}.${fraction}` : whole.toString();
}

function getTransferInput() {
  return {
    network: $("transferNetwork").value,
    asset: $("transferAsset").value,
    recipient: $("transferRecipient").value.trim(),
    amount: $("transferAmount").value.trim()
  };
}

function updateTransferAssets() {
  clearTransferState();

  const network = $("transferNetwork").value;
  const assetSelect = $("transferAsset");

  assetSelect.replaceChildren();

  const assets = network === "BSC"
    ? [
        ["BNB", "BNB"],
        ["BSC_USD", "BSC-USD (Binance-Peg BEP20)"]
      ]
    : [
        ["TRX", "TRX"],
        ["USDT", "USDT (TRC20)"]
      ];

  for (const [value, label] of assets) {
    const option = document.createElement("option");
    option.value = value;
    option.textContent = label;
    assetSelect.appendChild(option);
  }
}

function transferContextMatches() {
  if (!preparedTransfer || !preparedContext || !activeWallet) {
    return false;
  }

  const account = activeWallet.accounts[selectedAccountIndex];
  if (!account) return false;

  const current = getTransferInput();

  return (
    preparedContext.walletId === selectedWalletId &&
    preparedContext.accountIndex === selectedAccountIndex &&
    preparedContext.sender === account[current.network]?.address &&
    preparedContext.network === current.network &&
    preparedContext.asset === current.asset &&
    preparedContext.recipient === current.recipient &&
    preparedContext.amount === current.amount
  );
}

function showTransferQuote(result, input, sender) {
  const decimals = transferDecimals[input.asset];

  const lines = [
    "الشبكة: " + input.network + " Mainnet",
    "الأصل: " + input.asset,
    "المرسل: " + sender,
    "المستلم: " + result.recipient,
    "المبلغ: " + result.amount
  ];

  if (input.network === "BSC") {
    const nativeBalance = BigInt(result.nativeBalanceWei);
    const maximumFee = BigInt(result.maximumFeeWei);
    const transferValue = input.asset === "BNB"
      ? BigInt(result.builtTransaction.amountBaseUnits)
      : 0n;

    lines.push(
      "حد الغاز: " + result.gasLimit,
      "سعر الغاز: " + result.gasPriceWei + " Wei",
      "أقصى رسوم محتملة: " +
        formatTransferUnits(result.maximumFeeWei, 18) + " BNB",
      "رصيد BNB الحالي: " +
        formatTransferUnits(result.nativeBalanceWei, 18) + " BNB",
      "الرصيد المتبقي بعد حجز المبلغ والرسوم: " +
        formatTransferUnits(
          (nativeBalance - maximumFee - transferValue).toString(),
          18
        ) + " BNB"
    );
  } else {
    const trxBalance = BigInt(result.trxBalanceSun);
    const reserve = BigInt(result.requiredFeeReserveSun);
    const transferValue = input.asset === "TRX"
      ? BigInt(result.builtTransaction.amountBaseUnits)
      : 0n;

    lines.push(
      "الطاقة المطلوبة: " + result.energyRequired,
      "الطاقة المتاحة: " + result.availableEnergy,
      "عرض النطاق المتاح: " + result.availableBandwidth,
      "رسوم الشبكة المقدّرة: " +
        formatTransferUnits(result.estimatedNetworkFeeSun, 6) + " TRX",
      "احتياطي الرسوم المطلوب: " +
        formatTransferUnits(result.requiredFeeReserveSun, 6) + " TRX",
      "سقف رسوم تنفيذ العقد (ليس الرسوم الفعلية): " +
        formatTransferUnits(result.feeLimitSun, 6) + " TRX",
      "رصيد TRX الحالي: " +
        formatTransferUnits(result.trxBalanceSun, 6) + " TRX",
      "الرصيد المتبقي بعد حجز المبلغ والرسوم: " +
        formatTransferUnits(
          (trxBalance - reserve - transferValue).toString(),
          6
        ) + " TRX"
    );
  }

  if (result.tokenBalanceBaseUnits !== null) {
    lines.push(
      "رصيد العملة: " +
      formatTransferUnits(result.tokenBalanceBaseUnits, decimals)
    );
  }

  $("transferDetails").textContent = lines.join("\n");
  $("transferDetails").hidden = false;
}

$("transferNetwork").addEventListener("change", updateTransferAssets);

for (const id of [
  "transferAsset",
  "transferRecipient",
  "transferAmount"
]) {
  $(id).addEventListener("input", clearTransferState);
  $(id).addEventListener("change", clearTransferState);
}

$("prepareTransfer").addEventListener("click", async () => {
  if (transferBusy) return;

  clearTransferState();

  if (!activeWallet || !selectedWalletId) {
    transferMessage("افتح المحفظة أولاً.");
    return;
  }

  const input = getTransferInput();
  const account = activeWallet.accounts[selectedAccountIndex];
  const sender = account?.[input.network]?.address;

  if (!sender) {
    transferMessage("تعذر تحديد عنوان الحساب لهذه الشبكة.");
    return;
  }

  const button = $("prepareTransfer");
  transferBusy = true;
  button.disabled = true;
  transferMessage("جارٍ الاتصال بالشبكة وتجهيز التحويل...");

  try {
    const result = await prepareNetworkTransfer(input, sender);

    if (
      !activeWallet ||
      selectedWalletId === null ||
      activeWallet.accounts[selectedAccountIndex]?.[input.network]?.address !== sender ||
      JSON.stringify(getTransferInput()) !== JSON.stringify(input)
    ) {
      throw new Error("تغير الحساب أو بيانات التحويل أثناء التجهيز.");
    }

    preparedTransfer = result;
    preparedContext = {
      walletId: selectedWalletId,
      accountIndex: selectedAccountIndex,
      sender,
      ...input
    };

    showTransferQuote(result, input, sender);

    $("transferPassword").disabled = false;
    $("signTransfer").disabled = false;

    transferMessage(
      "تم تجهيز المعاملة. راجع العنوان والمبلغ والرسوم قبل التوقيع."
    );
  } catch (error) {
    console.error("TRANSFER PREPARATION ERROR:", error);
    clearTransferState();
    transferMessage(
      "تعذر تجهيز التحويل: " + (error?.message || "خطأ غير معروف")
    );
  } finally {
    transferBusy = false;
    button.disabled = false;
  }
});

$("signTransfer").addEventListener("click", async () => {
  if (transferBusy) return;

  if (!transferContextMatches()) {
    clearTransferState();
    transferMessage("انتهت صلاحية عرض التحويل. أعد مراجعته.");
    return;
  }

  const password = $("transferPassword").value;

  if (!password) {
    transferMessage("أدخل كلمة مرور المحفظة.");
    return;
  }

  const button = $("signTransfer");
  transferBusy = true;
  button.disabled = true;
  $("prepareTransfer").disabled = true;

  try {
    const vault = selectedWalletId === "legacy-default"
      ? await store.load()
      : await store.loadById(selectedWalletId);

    if (!vault) {
      throw new Error("تعذر تحميل الخزنة المشفرة.");
    }

    if (!transferContextMatches()) {
      throw new Error("تغير الحساب أو بيانات التحويل.");
    }

    const context = preparedContext;

    const signed = await signVaultTransaction(
      vault,
      password,
      {
        network: context.network,
        accountIndex: context.accountIndex,
        expectedAddress: context.sender,
        transfer: {
          network: context.network,
          asset: context.asset,
          recipient: context.recipient,
          amount: context.amount
        },
        builtTransaction: preparedTransfer.builtTransaction,
        feeQuote: {
          gasLimit: preparedTransfer.gasLimit,
          gasPriceWei: preparedTransfer.gasPriceWei,
          feeLimitSun: preparedTransfer.feeLimitSun
        }
      }
    );

    if (!transferContextMatches()) {
      signedTransfer = null;
      throw new Error("تغير الحساب بعد التوقيع. أُلغيت نتيجة التوقيع.");
    }

    signedTransfer = signed;
    $("broadcastTransfer").disabled = false;

    transferMessage(
      "اكتمل التوقيع محلياً. راجع التفاصيل قبل البث."
    );
  } catch (error) {
    signedTransfer = null;
    console.error("TRANSFER SIGNING ERROR:", error);
    transferMessage(
      "فشل التوقيع: " + (error?.message || "خطأ غير معروف")
    );
  } finally {
    $("transferPassword").value = "";
    transferBusy = false;
    button.disabled = false;
    $("prepareTransfer").disabled = false;
  }
});


$("broadcastTransfer").addEventListener("click", async () => {
  if (transferBusy || !signedTransfer) return;

  if (!transferContextMatches()) {
    clearTransferState();
    transferMessage("انتهت صلاحية التحويل. أعد التجهيز.");
    return;
  }

  const context = preparedContext;

  const approved = window.confirm([
    "تأكيد بث معاملة حقيقية؟",
    "",
    "الشبكة: " + context.network,
    "العملة: " + context.asset,
    "المبلغ: " + context.amount,
    "المستلم: " + context.recipient,
    "",
    "هل توافق على إرسال هذه المعاملة؟"
  ].join("\n"));

  if (!approved) {
    transferMessage("أُلغي البث. لم تُرسل المعاملة.");
    return;
  }

  const signed = signedTransfer;
  signedTransfer = null;
  transferBusy = true;

  $("broadcastTransfer").disabled = true;
  $("signTransfer").disabled = true;
  $("prepareTransfer").disabled = true;

  transferMessage("جارٍ إرسال المعاملة إلى الشبكة...");

  try {
    if (!transferContextMatches()) {
      throw new Error("تغير الحساب أو بيانات التحويل.");
    }

    const result = await broadcastSignedTransaction(signed, {
      network: context.network,
      asset: context.asset,
      sender: context.sender,
      recipient: context.recipient,
      amount: context.amount,
      feeQuote: {
        gasLimit: preparedTransfer.gasLimit,
        gasPriceWei: preparedTransfer.gasPriceWei,
        feeLimitSun: preparedTransfer.feeLimitSun
      }
    });

    transferMessage([
      "تم إرسال المعاملة إلى الشبكة.",
      "الشبكة: " + result.network,
      "معرّف المعاملة: " + result.txid,
      "تحقق من تأكيدها على مستكشف الشبكة."
    ].join("\n"));

  } catch (error) {
    console.error("TRANSFER BROADCAST ERROR:", error);
    transferMessage(
      "تعذر تأكيد نتيجة البث: " +
      (error?.message || "خطأ غير معروف") +
      "\nلا تعاود الإرسال قبل التحقق من حالة المعاملة."
    );
  } finally {
    transferBusy = false;
    $("prepareTransfer").disabled = false;
    $("transferPassword").value = "";
  }
});

// Invalidate any prepared or signed transaction when the account changes.
const originalRenderSelectedAccount = renderSelectedAccount;

function invalidateTransferOnAccountChange() {
  clearTransferState();
}

$("accountSelect").addEventListener(
  "change",
  invalidateTransferOnAccountChange
);

updateTransferAssets();

(async function initialize() {
  try {
    const count = await refreshSavedWallets();

    if (count) {
      setStatus(`توجد ${count} محفظة محفوظة`);
    } else {
      setStatus("لا توجد محفظة");
    }
  } catch {
    setStatus("تعذر الوصول للتخزين");
  }

  showPanel("welcome");
})();
