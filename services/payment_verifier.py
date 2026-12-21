import os
import json
import hashlib
import urllib.request
import urllib.error

from decimal import Decimal, InvalidOperation


BSC_CHAIN_ID = 56
BSC_USDT = "0x55d398326f99059ff775485246999027b3197955"
TRON_USDT = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"

TRANSFER_TOPIC = (
    "0xddf252ad1be2c89b69c2b068fc378daa"
    "952ba7f163c4a11628f55a4df523b3ef"
)


class VerificationError(Exception):
    pass


def rpc_request(url, payload, headers=None):
    request_headers = {
        "Content-Type": "application/json",
    }
    if headers:
        request_headers.update(headers)

    request = urllib.request.Request(
        url,
        data=json.dumps(payload).encode(),
        headers=request_headers,
        method="POST",
    )

    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            result = json.loads(response.read().decode())
    except Exception as exc:
        raise VerificationError(
            f"تعذر الاتصال بمزود الشبكة: {exc}"
        )

    if isinstance(result, dict) and result.get("error"):
        raise VerificationError("أعاد مزود الشبكة خطأ.")

    return result


def amount_to_units(amount, decimals):
    try:
        value = Decimal(str(amount))
    except InvalidOperation:
        raise VerificationError("المبلغ غير صالح.")

    if not value.is_finite() or value <= 0:
        raise VerificationError("المبلغ يجب أن يكون موجباً.")

    scaled = value * (Decimal(10) ** decimals)

    if scaled != scaled.to_integral_value():
        raise VerificationError("دقة المبلغ أكبر من دقة التوكن.")

    return int(scaled)


def tron_base58_to_hex(address):
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

    number = 0
    for char in address:
        if char not in alphabet:
            raise VerificationError("عنوان TRON غير صالح.")
        number = number * 58 + alphabet.index(char)

    raw = number.to_bytes((number.bit_length() + 7) // 8, "big")
    raw = b"\x00" * (len(address) - len(address.lstrip("1"))) + raw

    if len(raw) != 25:
        raise VerificationError("طول عنوان TRON غير صالح.")

    body, checksum = raw[:-4], raw[-4:]
    expected = hashlib.sha256(
        hashlib.sha256(body).digest()
    ).digest()[:4]

    if checksum != expected or body[0] != 0x41:
        raise VerificationError("فشل التحقق من عنوان TRON.")

    return body.hex()


def verify_bsc(tx_hash, recipient, token_contract, amount, confirmations_required):
    rpc = os.getenv("BSC_RPC_URL")
    if not rpc:
        raise VerificationError("BSC_RPC_URL غير مضبوط.")

    if token_contract.lower() != BSC_USDT:
        raise VerificationError("عقد USDT على BSC لا يطابق العقد المعتمد.")

    recipient = str(recipient).strip()
    if (
        len(recipient) != 42
        or not recipient.startswith("0x")
        or not all(c in "0123456789abcdefABCDEF" for c in recipient[2:])
    ):
        raise VerificationError("عنوان استقبال BSC غير صالح.")

    tx_hash = str(tx_hash).strip()
    if len(tx_hash) == 64:
        tx_hash = "0x" + tx_hash

    if len(tx_hash) != 66 or not tx_hash.startswith("0x"):
        raise VerificationError("رقم معاملة BSC غير صالح.")

    if not all(c in "0123456789abcdefABCDEF" for c in tx_hash[2:]):
        raise VerificationError("رقم معاملة BSC غير صالح.")

    chain = rpc_request(rpc, {
        "jsonrpc": "2.0",
        "method": "eth_chainId",
        "params": [],
        "id": 1,
    })

    if int(chain.get("result", "0x0"), 16) != BSC_CHAIN_ID:
        raise VerificationError("مزود RPC لا يتصل بشبكة BSC الرئيسية.")

    receipt = rpc_request(rpc, {
        "jsonrpc": "2.0",
        "method": "eth_getTransactionReceipt",
        "params": [tx_hash],
        "id": 2,
    }).get("result")

    if not receipt:
        raise VerificationError("المعاملة غير موجودة أو لم تُضمّن بعد.")

    if receipt.get("status") != "0x1":
        raise VerificationError("تنفيذ المعاملة لم ينجح.")

    block_number = int(receipt["blockNumber"], 16)

    current = rpc_request(rpc, {
        "jsonrpc": "2.0",
        "method": "eth_blockNumber",
        "params": [],
        "id": 3,
    })

    current_block = int(current["result"], 16)
    confirmations = current_block - block_number + 1

    if confirmations < confirmations_required:
        raise VerificationError(
            f"التأكيدات غير كافية: {confirmations}/{confirmations_required}"
        )

    expected_units = amount_to_units(amount, 18)
    total_received = 0
    recipient_topic = "0x" + recipient[2:].lower().zfill(64)

    for log in receipt.get("logs", []):
        if log.get("address", "").lower() != BSC_USDT:
            continue

        topics = log.get("topics", [])
        if len(topics) < 3:
            continue

        if topics[0].lower() != TRANSFER_TOPIC:
            continue

        if topics[2].lower() != recipient_topic:
            continue

        total_received += int(log.get("data", "0x0"), 16)

    if total_received != expected_units:
        raise VerificationError(
            "المبلغ المستلم لا يطابق مبلغ الاستشارة المطلوب."
        )

    return {
        "verified": True,
        "network": "bsc",
        "confirmations": confirmations,
        "amount": str(amount),
        "decimals": 18,
        "tx_hash": tx_hash.lower(),
    }


def verify_tron(tx_hash, recipient, token_contract, amount, confirmations_required):
    rpc = os.getenv("TRON_RPC_URL")
    if not rpc:
        raise VerificationError("TRON_RPC_URL غير مضبوط.")

    if token_contract != TRON_USDT:
        raise VerificationError("عقد USDT على TRON لا يطابق العقد المعتمد.")

    tx_hash = str(tx_hash).strip().lower()
    if (
        len(tx_hash) != 64
        or not all(c in "0123456789abcdef" for c in tx_hash)
    ):
        raise VerificationError("رقم معاملة TRON غير صالح.")

    headers = {}
    api_key = os.getenv("TRON_API_KEY")
    if api_key:
        headers["TRON-PRO-API-KEY"] = api_key

    info = rpc_request(
        rpc + "/walletsolidity/gettransactioninfobyid",
        {"value": tx_hash},
        headers,
    )

    if not info or not info.get("blockNumber"):
        raise VerificationError("معاملة TRON غير موجودة أو غير مؤكدة.")

    receipt = info.get("receipt", {})
    if receipt.get("result") != "SUCCESS":
        raise VerificationError("تنفيذ معاملة TRON لم ينجح.")

    current = rpc_request(
        rpc + "/walletsolidity/getnowblock",
        {},
        headers,
    )

    current_block = current.get("block_header", {}).get(
        "raw_data", {}
    ).get("number")

    if current_block is None:
        raise VerificationError("تعذر قراءة ارتفاع كتلة TRON.")

    confirmations = int(current_block) - int(info["blockNumber"]) + 1

    if confirmations < confirmations_required:
        raise VerificationError(
            f"التأكيدات غير كافية: {confirmations}/{confirmations_required}"
        )

    expected_units = amount_to_units(amount, 6)
    recipient_hex = tron_base58_to_hex(recipient)[2:].lower()
    contract_hex = tron_base58_to_hex(token_contract)[2:].lower()

    total_received = 0

    for log in info.get("log", []):
        raw_address = str(log.get("address", "")).lower().removeprefix("0x")

        # TRON قد يعيد العنوان مع بادئة الشبكة 41 أو بدونها.
        if len(raw_address) == 42 and raw_address.startswith("41"):
            raw_address = raw_address[2:]

        if raw_address != contract_hex:
            continue

        topics = log.get("topics", [])
        if len(topics) < 3:
            continue

        event_topic = str(topics[0]).lower().removeprefix("0x")
        if event_topic != TRANSFER_TOPIC[2:]:
            continue

        destination = str(topics[2]).lower().removeprefix("0x")
        if len(destination) < 40:
            raise VerificationError("سجل تحويل TRON يحتوي عنوان مستلم غير صالح.")

        destination = destination[-40:]
        if destination != recipient_hex:
            continue

        raw_data = str(log.get("data", "")).lower().removeprefix("0x")
        if not raw_data or not all(c in "0123456789abcdef" for c in raw_data):
            raise VerificationError("بيانات تحويل USDT على TRON غير صالحة.")

        total_received += int(raw_data, 16)

    if total_received != expected_units:
        raise VerificationError(
            "المبلغ المستلم لا يطابق مبلغ الاستشارة المطلوب."
        )

    return {
        "verified": True,
        "network": "tron",
        "confirmations": confirmations,
        "amount": str(amount),
        "decimals": 6,
        "tx_hash": tx_hash,
    }


def verify_usdt_payment(
    network_code,
    tx_hash,
    recipient,
    token_contract,
    amount,
    confirmations_required,
):
    network = str(network_code).strip().lower()

    if confirmations_required < 1:
        raise VerificationError("عدد التأكيدات المطلوب غير صالح.")

    if network == "bsc":
        return verify_bsc(
            tx_hash,
            recipient,
            token_contract,
            amount,
            confirmations_required,
        )

    if network == "tron":
        return verify_tron(
            tx_hash,
            recipient,
            token_contract,
            amount,
            confirmations_required,
        )

    raise VerificationError("الشبكة غير مدعومة.")
