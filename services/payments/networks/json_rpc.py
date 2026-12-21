import uuid

from services.payments.http_client import (
    PaymentHTTPClient,
    PaymentNetworkHTTPError,
)


class JSONRPCError(Exception):
    """خطأ في بروتوكول JSON-RPC."""


class JSONRPCClient:
    def __init__(self, http_client: PaymentHTTPClient):
        self.http = http_client

    async def call(self, endpoint: str, method: str, params=None):
        request_id = str(uuid.uuid4())

        payload = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
            "params": params if params is not None else [],
        }

        try:
            response = await self.http.post_json(
                endpoint,
                payload,
            )
        except PaymentNetworkHTTPError:
            raise

        if not isinstance(response, dict):
            raise JSONRPCError("استجابة JSON-RPC غير صالحة")

        if response.get("id") != request_id:
            raise JSONRPCError("معرّف الاستجابة لا يطابق الطلب")

        if "error" in response:
            error = response["error"]
            raise JSONRPCError(f"خطأ من الشبكة: {error}")

        if "result" not in response:
            raise JSONRPCError("استجابة JSON-RPC لا تحتوي على result")

        return response["result"]
