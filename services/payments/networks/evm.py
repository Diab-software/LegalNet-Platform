from services.payments.networks.json_rpc import JSONRPCClient


class EVMNetworkError(Exception):
    """خطأ في شبكة EVM."""


class EVMClient:
    TRANSFER_TOPIC = (
        "0xddf252ad1be2c89b69c2b068fc378daa"
        "952ba7f163c4a11628f55a4df523b3ef"
    )

    def __init__(self, rpc: JSONRPCClient, endpoint: str):
        self.rpc = rpc
        self.endpoint = endpoint

    @staticmethod
    def _validate_address(address: str) -> str:
        if not isinstance(address, str):
            raise EVMNetworkError("العنوان غير صالح")

        if not address.startswith("0x") or len(address) != 42:
            raise EVMNetworkError("صيغة عنوان EVM غير صحيحة")

        try:
            int(address[2:], 16)
        except ValueError as exc:
            raise EVMNetworkError("العنوان يحتوي أحرفاً غير صالحة") from exc

        return address.lower()

    async def get_chain_id(self) -> int:
        result = await self.rpc.call(
            self.endpoint,
            "eth_chainId",
        )

        try:
            return int(result, 16)
        except (TypeError, ValueError) as exc:
            raise EVMNetworkError(
                "رقم الشبكة chain_id غير صالح"
            ) from exc

    async def get_block_number(self) -> int:
        result = await self.rpc.call(
            self.endpoint,
            "eth_blockNumber",
        )

        try:
            return int(result, 16)
        except (TypeError, ValueError) as exc:
            raise EVMNetworkError(
                "رقم الكتلة غير صالح"
            ) from exc

    async def verify_network(self, expected_chain_id: int) -> bool:
        actual_chain_id = await self.get_chain_id()

        if actual_chain_id != expected_chain_id:
            raise EVMNetworkError(
                f"شبكة غير مطابقة: المتوقع {expected_chain_id} "
                f"والفعلي {actual_chain_id}"
            )

        return True

    async def get_transfer_logs(
        self,
        contract_address: str,
        recipient_address: str,
        from_block: int,
        to_block: int,
    ) -> list:
        contract = self._validate_address(contract_address)
        recipient = self._validate_address(recipient_address)

        if (
            not isinstance(from_block, int)
            or isinstance(from_block, bool)
            or not isinstance(to_block, int)
            or isinstance(to_block, bool)
        ):
            raise EVMNetworkError("أرقام الكتل يجب أن تكون أعداداً صحيحة")

        if from_block < 0 or to_block < from_block:
            raise EVMNetworkError("نطاق الكتل غير صالح")

        if to_block - from_block > 1999:
            raise EVMNetworkError("نطاق البحث يتجاوز 2000 كتلة")

        recipient_topic = "0x" + recipient[2:].rjust(64, "0")

        result = await self.rpc.call(
            self.endpoint,
            "eth_getLogs",
            [{
                "address": contract,
                "fromBlock": hex(from_block),
                "toBlock": hex(to_block),
                "topics": [
                    self.TRANSFER_TOPIC,
                    None,
                    recipient_topic,
                ],
            }],
        )

        if not isinstance(result, list):
            raise EVMNetworkError("سجلات التحويل المستلمة غير صالحة")

        return result

    @classmethod
    def parse_transfer_log(cls, log: dict, expected_contract=None) -> dict:
        if not isinstance(log, dict):
            raise EVMNetworkError("سجل التحويل غير صالح")

        if log.get("removed") is True:
            raise EVMNetworkError("حدث التحويل محذوف من السلسلة")

        address = cls._validate_address(log.get("address"))

        if expected_contract is not None:
            expected = cls._validate_address(expected_contract)
            if address != expected:
                raise EVMNetworkError("عقد التحويل غير مطابق")

        topics = log.get("topics")

        if not isinstance(topics, list) or len(topics) != 3:
            raise EVMNetworkError("موضوعات حدث Transfer غير صالحة")

        if topics[0].lower() != cls.TRANSFER_TOPIC:
            raise EVMNetworkError("توقيع الحدث غير مطابق لـ Transfer")

        def decode_topic(value):
            if not isinstance(value, str):
                raise EVMNetworkError("Topic غير صالح")

            if len(value) != 66 or not value.startswith("0x"):
                raise EVMNetworkError("طول Topic غير صحيح")

            try:
                int(value[2:], 16)
            except ValueError as exc:
                raise EVMNetworkError("Topic يحتوي بيانات غير صالحة") from exc

            if value[2:26] != "0" * 24:
                raise EVMNetworkError(
                    "عنوان EVM داخل Topic يحتوي بايتات زائدة غير صفرية"
                )

            return "0x" + value[-40:].lower()

        sender = decode_topic(topics[1])
        recipient = decode_topic(topics[2])

        data = log.get("data")

        if not isinstance(data, str) or len(data) != 66 or not data.startswith("0x"):
            raise EVMNetworkError("قيمة التحويل غير صالحة")

        try:
            amount_raw = int(data[2:], 16)
        except ValueError as exc:
            raise EVMNetworkError("قيمة التحويل ليست Hex صالحاً") from exc

        tx_hash = log.get("transactionHash")
        block_number = log.get("blockNumber")
        log_index = log.get("logIndex")

        if not isinstance(tx_hash, str) or len(tx_hash) != 66 or not tx_hash.startswith("0x"):
            raise EVMNetworkError("هاش المعاملة غير صالح")

        try:
            int(tx_hash[2:], 16)
            block_number_int = int(block_number, 16)
            log_index_int = int(log_index, 16)
        except (TypeError, ValueError) as exc:
            raise EVMNetworkError("بيانات الكتلة أو المعاملة غير صالحة") from exc

        if block_number_int < 0 or log_index_int < 0:
            raise EVMNetworkError("رقم الكتلة أو الحدث غير صالح")

        return {
            "contract_address": address,
            "sender": sender,
            "recipient": recipient,
            "amount_raw": amount_raw,
            "transaction_hash": tx_hash.lower(),
            "block_number": block_number_int,
            "log_index": log_index_int,
        }

    @classmethod
    def parse_transfer_logs(cls, logs: list, expected_contract=None) -> list:
        if not isinstance(logs, list):
            raise EVMNetworkError("قائمة أحداث التحويل غير صالحة")

        return [
            cls.parse_transfer_log(log, expected_contract)
            for log in logs
        ]

    @classmethod
    def validate_receipt_transfers(
        cls,
        receipt: dict,
        expected_contract: str,
        expected_recipient: str,
    ) -> dict:
        if not isinstance(receipt, dict):
            raise EVMNetworkError("إيصال المعاملة غير صالح")

        if receipt.get("status") is not True:
            raise EVMNetworkError("المعاملة لم تنجح")

        tx_hash = receipt.get("transaction_hash")
        block_number = receipt.get("block_number")
        block_hash = receipt.get("block_hash")
        logs = receipt.get("logs")

        if (
            not isinstance(tx_hash, str)
            or len(tx_hash) != 66
            or not tx_hash.startswith("0x")
        ):
            raise EVMNetworkError("هاش المعاملة في الإيصال غير صالح")

        try:
            int(tx_hash[2:], 16)
        except ValueError as exc:
            raise EVMNetworkError("هاش المعاملة في الإيصال غير صالح") from exc

        if (
            isinstance(block_number, bool)
            or not isinstance(block_number, int)
            or block_number < 0
        ):
            raise EVMNetworkError("رقم كتلة الإيصال غير صالح")

        if (
            not isinstance(block_hash, str)
            or len(block_hash) != 66
            or not block_hash.startswith("0x")
        ):
            raise EVMNetworkError("هاش كتلة الإيصال غير صالح")

        try:
            int(block_hash[2:], 16)
        except ValueError as exc:
            raise EVMNetworkError("هاش كتلة الإيصال غير صالح") from exc

        if not isinstance(logs, list):
            raise EVMNetworkError("قائمة أحداث الإيصال غير صالحة")

        contract = cls._validate_address(expected_contract)
        recipient = cls._validate_address(expected_recipient)

        matched = []
        total_amount = 0
        seen_log_indexes = set()

        for log in logs:
            if not isinstance(log, dict):
                raise EVMNetworkError("أحد أحداث الإيصال غير صالح")

            log_address = log.get("address")
            if not isinstance(log_address, str):
                raise EVMNetworkError("عنوان عقد الحدث غير صالح")

            try:
                normalized_address = cls._validate_address(log_address)
            except EVMNetworkError:
                raise

            if normalized_address != contract:
                continue

            topics = log.get("topics")
            if not isinstance(topics, list) or not topics:
                raise EVMNetworkError("موضوعات حدث العقد غير صالحة")

            topic0 = topics[0]
            if not isinstance(topic0, str):
                raise EVMNetworkError("توقيع الحدث غير صالح")

            if topic0.lower() != cls.TRANSFER_TOPIC:
                continue

            event = cls.parse_transfer_log(log, expected_contract=contract)

            if event["log_index"] in seen_log_indexes:
                raise EVMNetworkError("حدث تحويل مكرر داخل الإيصال")

            seen_log_indexes.add(event["log_index"])

            if event["transaction_hash"] != tx_hash.lower():
                raise EVMNetworkError("هاش الحدث لا يطابق هاش الإيصال")

            if event["block_number"] != block_number:
                raise EVMNetworkError("رقم كتلة الحدث لا يطابق الإيصال")

            event_block_hash = log.get("blockHash")
            if (
                not isinstance(event_block_hash, str)
                or len(event_block_hash) != 66
                or not event_block_hash.startswith("0x")
            ):
                raise EVMNetworkError("هاش كتلة الحدث غير صالح")

            try:
                int(event_block_hash[2:], 16)
            except ValueError as exc:
                raise EVMNetworkError("هاش كتلة الحدث غير صالح") from exc

            if event_block_hash.lower() != block_hash.lower():
                raise EVMNetworkError("هاش كتلة الحدث لا يطابق الإيصال")

            if event["recipient"] != recipient:
                continue

            matched.append(event)
            total_amount += event["amount_raw"]

        if not matched:
            raise EVMNetworkError("لم يتم العثور على تحويل مطابق للمستلم")

        return {
            "transaction_hash": tx_hash.lower(),
            "block_number": block_number,
            "block_hash": block_hash.lower(),
            "transfers": matched,
            "received_amount_raw": total_amount,
        }

    async def get_token_decimals(self, contract_address: str) -> int:
        contract = self._validate_address(contract_address)

        result = await self.rpc.call(
            self.endpoint,
            "eth_call",
            [
                {
                    "to": contract,
                    "data": "0x313ce567",
                },
                "latest",
            ],
        )

        if not isinstance(result, str):
            raise EVMNetworkError("استجابة decimals غير صالحة")

        if (
            not result.startswith("0x")
            or len(result) != 66
        ):
            raise EVMNetworkError("قيمة decimals غير صالحة")

        try:
            decimals = int(result[2:], 16)
        except ValueError as exc:
            raise EVMNetworkError(
                "قيمة decimals ليست Hex صالحاً"
            ) from exc

        if not 0 <= decimals <= 255:
            raise EVMNetworkError("قيمة decimals خارج النطاق المسموح")

        return decimals

    async def get_transaction_receipt(self, tx_hash: str):
        if (
            not isinstance(tx_hash, str)
            or len(tx_hash) != 66
            or not tx_hash.startswith("0x")
        ):
            raise EVMNetworkError("هاش المعاملة غير صالح")

        try:
            int(tx_hash[2:], 16)
        except ValueError as exc:
            raise EVMNetworkError("هاش المعاملة ليس Hex صالحاً") from exc

        receipt = await self.rpc.call(
            self.endpoint,
            "eth_getTransactionReceipt",
            [tx_hash.lower()],
        )

        if receipt is None:
            return None

        if not isinstance(receipt, dict):
            raise EVMNetworkError("إيصال المعاملة غير صالح")

        receipt_hash = receipt.get("transactionHash")

        if (
            not isinstance(receipt_hash, str)
            or receipt_hash.lower() != tx_hash.lower()
        ):
            raise EVMNetworkError("هاش الإيصال لا يطابق المعاملة المطلوبة")

        status = receipt.get("status")

        if status not in ("0x0", "0x1"):
            raise EVMNetworkError("حالة المعاملة غير صالحة")

        block_number = receipt.get("blockNumber")
        block_hash = receipt.get("blockHash")
        logs = receipt.get("logs")

        if (
            not isinstance(block_number, str)
            or not block_number.startswith("0x")
            or not isinstance(block_hash, str)
            or len(block_hash) != 66
            or not block_hash.startswith("0x")
            or not isinstance(logs, list)
        ):
            raise EVMNetworkError("بيانات الكتلة أو السجلات غير صالحة")

        try:
            block_number_int = int(block_number, 16)
            int(block_hash[2:], 16)
        except ValueError as exc:
            raise EVMNetworkError("بيانات الكتلة ليست Hex صالحة") from exc

        if block_number_int < 0:
            raise EVMNetworkError("رقم الكتلة غير صالح")

        return {
            "transaction_hash": tx_hash.lower(),
            "status": status == "0x1",
            "block_number": block_number_int,
            "block_hash": block_hash.lower(),
            "logs": logs,
        }

    async def get_confirmations(self, receipt: dict) -> int:
        if receipt is None:
            return 0

        if not isinstance(receipt, dict):
            raise EVMNetworkError("بيانات الإيصال غير صالحة")

        if receipt.get("status") is not True:
            raise EVMNetworkError("لا يمكن تأكيد معاملة فاشلة")

        block_number = receipt.get("block_number")
        if (
            not isinstance(block_number, int)
            or isinstance(block_number, bool)
            or block_number < 0
        ):
            raise EVMNetworkError("رقم كتلة الإيصال غير صالح")

        block_hash = receipt.get("block_hash")
        if (
            not isinstance(block_hash, str)
            or len(block_hash) != 66
            or not block_hash.startswith("0x")
        ):
            raise EVMNetworkError("بصمة كتلة الإيصال غير صالحة")

        try:
            int(block_hash[2:], 16)
        except ValueError as exc:
            raise EVMNetworkError("بصمة كتلة الإيصال غير صالحة") from exc

        canonical_block = await self.rpc.call(
            self.endpoint,
            "eth_getBlockByNumber",
            [hex(block_number), False],
        )

        if not isinstance(canonical_block, dict):
            raise EVMNetworkError("تعذر العثور على كتلة الإيصال")

        canonical_hash = canonical_block.get("hash")
        if (
            not isinstance(canonical_hash, str)
            or len(canonical_hash) != 66
            or not canonical_hash.startswith("0x")
        ):
            raise EVMNetworkError("بصمة الكتلة الحالية غير صالحة")

        try:
            int(canonical_hash[2:], 16)
        except ValueError as exc:
            raise EVMNetworkError("بصمة الكتلة الحالية غير صالحة") from exc

        if canonical_hash.lower() != block_hash.lower():
            raise EVMNetworkError(
                "كتلة المعاملة تغيرت، المعاملة ليست في السلسلة الرئيسية"
            )

        latest_block = await self.get_block_number()

        if latest_block < block_number:
            raise EVMNetworkError(
                "كتلة الإيصال أحدث من آخر كتلة في الشبكة"
            )

        return latest_block - block_number + 1
