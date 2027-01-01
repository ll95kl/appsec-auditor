"""Read-only HTTP client: GET/HEAD/OPTIONS only, host allow-list, SSRF re-check, rate limit, body cap."""
import asyncio
import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

import httpx

from target_verifier import VerificationError, assert_safe_host

ALLOWED_METHODS = {"GET", "HEAD", "OPTIONS"}
MAX_BODY = 2 * 1024 * 1024
UA = "AppSecPostureAuditor/1.0 (read-only; owner-verified scan)"


@dataclass
class Resp:
    url: str
    status: int
    headers: httpx.Headers
    text: str = ""
    error: Optional[str] = None

    @property
    def ctype(self) -> str:
        return self.headers.get("content-type", "").lower()

    @property
    def is_html(self) -> bool:
        return "html" in self.ctype


class SafeClient:
    def __init__(self, origin: str, *, allow_loopback: bool = False, rps: float = 4.0, max_requests: int = 400):
        self.allow_loopback = allow_loopback
        self.allowed_hosts = {urlsplit(origin).hostname}
        self.rps, self.max_requests, self.count = rps, max_requests, 0
        self._last, self._lock = 0.0, asyncio.Lock()
        self._client = httpx.AsyncClient(follow_redirects=False, timeout=10, headers={"User-Agent": UA})

    def allow_host(self, url: str) -> None:
        """Permit one extra host (e.g. the project's Supabase API). Hosted Supabase or same-origin only."""
        host = urlsplit(url).hostname or ""
        if host in self.allowed_hosts:
            return
        if not host.endswith((".supabase.co", ".supabase.in")):
            raise PermissionError(f"Host {host} is outside the verified scope")
        assert_safe_host(host, self.allow_loopback)
        self.allowed_hosts.add(host)

    async def request(self, method: str, url: str, headers: Optional[dict] = None) -> Resp:
        method = method.upper()
        if method not in ALLOWED_METHODS:
            raise PermissionError(f"{method} is not allowed: scanner is read-only")
        host = urlsplit(url).hostname
        if host not in self.allowed_hosts:
            raise PermissionError(f"Host {host} is outside the verified scope")
        if self.count >= self.max_requests:
            raise RuntimeError("Request budget exhausted")
        self.count += 1
        try:
            await asyncio.to_thread(assert_safe_host, host, self.allow_loopback)
        except VerificationError as e:
            return Resp(url, 0, httpx.Headers(), error=str(e))
        async with self._lock:
            wait = self._last + 1 / self.rps - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            self._last = time.monotonic()
        try:
            async with self._client.stream(method, url, headers=headers) as r:
                body = b""
                if method != "HEAD":
                    async for chunk in r.aiter_bytes():
                        body += chunk
                        if len(body) > MAX_BODY:
                            break
                return Resp(str(r.url), r.status_code, r.headers, body.decode("utf-8", "replace"))
        except httpx.HTTPError as e:
            return Resp(url, 0, httpx.Headers(), error=type(e).__name__)

    async def aclose(self) -> None:
        await self._client.aclose()
