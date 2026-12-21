import httpx


class PaymentNetworkHTTPError(Exception):
    """خطأ أثناء الاتصال بمزود الشبكة."""


class PaymentHTTPClient:
    def __init__(self):
        self.timeout = httpx.Timeout(
            connect=10.0,
            read=30.0,
            write=15.0,
            pool=10.0,
        )

        self.limits = httpx.Limits(
            max_connections=20,
            max_keepalive_connections=10,
        )

        self.client = httpx.AsyncClient(
            timeout=self.timeout,
            limits=self.limits,
            follow_redirects=False,
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )

    async def get_json(self, url, params=None):
        return await self._request("GET", url, params=params)

    async def post_json(self, url, payload):
        return await self._request("POST", url, json=payload)

    async def _request(self, method, url, **kwargs):
        try:
            response = await self.client.request(
                method,
                url,
                **kwargs,
            )

            response.raise_for_status()

            try:
                return response.json()
            except ValueError as exc:
                raise PaymentNetworkHTTPError(
                    "استجابة مزود الشبكة ليست JSON صالحاً"
                ) from exc

        except httpx.HTTPStatusError as exc:
            raise PaymentNetworkHTTPError(
                f"مزود الشبكة أعاد HTTP {exc.response.status_code}"
            ) from exc

        except httpx.RequestError as exc:
            raise PaymentNetworkHTTPError(
                "تعذر الاتصال بمزود الشبكة"
            ) from exc

    async def close(self):
        await self.client.aclose()
