"""How the client talks to Sigill: the system's own key, trying again, and what is said when it does not work.

Three promises to a program that depends on this (README, "When Sigill cannot be reached"):

- making the client never calls Sigill, so a program starts also when Sigill is down;
- a call waits at most about its ``timeout``, all attempts together, and then raises;
- :class:`SigillUnreachable` means try later, :class:`SigillKeyRefused` means a person has to do something.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import random
import secrets
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from sigill_sdk._errors import ApiKeyRefused, SigillBusy, SigillKeyRefused, SigillUnreachable

KEY_VARIABLE = "SIGILL_KEY"
KEY_PREFIX = "sgk_"
NO_KEY = f"No key. Connect your system under Connections at sigill.ai and set {KEY_VARIABLE}."
# What Sigill answers without a key: checking, and the public lookup. Digests and signatures only.
CHECKS = ("/seal/verify-objects", "/seal/verify-hash", "/api/lookup/")
_log = logging.getLogger("sigill_sdk")

# Growing pauses between attempts, spread out so that many containers do not come back at the same moment.
RETRY_DELAYS = (0.5, 1.0, 2.0, 4.0)
RETRY_BUDGET = 10.0
_BUSY = (408, 429, 500, 502, 503, 504)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def retryable(resp: httpx.Response) -> bool:
    return resp.status_code in _BUSY or resp.status_code == 409 and _json(resp).get("code") == "idempotency_in_progress"


def _json(resp: httpx.Response) -> dict:
    try:
        data = resp.json()
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _left(deadline: float | None) -> float | None:
    return None if deadline is None else max(deadline - time.monotonic(), 0.001)


def _send_by(http: httpx.Client, request: httpx.Request, deadline: float | None, **kwargs: Any) -> httpx.Response:
    """Sends, and reads the whole answer by ``deadline``. httpx limits each wait for the server and not all of them
    together, so an answer that trickles in is cut here: at the deadline, plus at most one such wait."""
    left = _left(deadline)
    if left is not None:
        waits = request.extensions.get("timeout") or dict.fromkeys(("connect", "read", "write", "pool"))
        request.extensions["timeout"] = {k: left if v is None else min(v, left) for k, v in waits.items()}
    resp = http.send(request, stream=True, **kwargs)
    if resp.is_stream_consumed:  # a transport that hands over whole answers
        return resp
    try:
        body = bytearray()
        for chunk in resp.iter_raw():  # as it arrives: unpacked, a stream that says nothing would never come by here
            body += chunk
            if deadline is not None and time.monotonic() > deadline:
                raise httpx.ReadTimeout("the answer took too long", request=request)
    finally:
        resp.close()
    headers = [(k, v) for k, v in resp.headers.multi_items() if k.lower() != "transfer-encoding"]
    return httpx.Response(resp.status_code, headers=headers, content=bytes(body), request=resp.request)


def _retry_after(resp: httpx.Response | None) -> float | None:
    try:
        seconds = float(resp.headers.get("Retry-After", "")) if resp is not None else -1.0
    except ValueError:
        return None
    return min(seconds, 5.0) if seconds >= 0 else None


class SystemKey:
    """The key made under Connections at sigill.ai: the system's id and the private half of its key. It signs short
    requests for access (RFC 7523) and is itself never sent."""

    def __init__(self, text: str) -> None:
        try:
            raw = base64.b64decode(text.strip()[len(KEY_PREFIX):], altchars=b"-_", validate=True)
            if not text.strip().startswith(KEY_PREFIX) or len(raw) != 48:
                raise ValueError
            self.id = str(uuid.UUID(bytes=raw[:16]))
            self._private = ec.derive_private_key(int.from_bytes(raw[16:], "big"), ec.SECP256R1())
        except ValueError:
            # Never the value itself: this ends up in logs.
            raise ValueError(f"{KEY_VARIABLE} is not a whole key from Sigill. It starts with {KEY_PREFIX} and has 68 "
                             "characters.") from None

    def __repr__(self) -> str:
        return f"SystemKey({self.id})"

    def signed_request(self, audience: str) -> str:
        # Sigill takes at most five minutes: the middle of that leaves room for a clock that is off either way.
        claims = {"iss": self.id, "sub": self.id, "aud": audience, "jti": secrets.token_hex(16),
                  "exp": int(time.time()) + 150}
        text = ".".join(_b64(json.dumps(part, separators=(",", ":")).encode()) for part in
                        ({"alg": "ES256", "typ": "JWT"}, claims))
        r, s = decode_dss_signature(self._private.sign(text.encode("ascii"), ec.ECDSA(hashes.SHA256())))
        return f"{text}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


@dataclass(frozen=True)
class ConnectionCheck:
    """What :meth:`SigillClient.check_connection` found. Truthy when Sigill answered and took the key."""

    ok: bool
    problem: str | None = None
    """Why not, in words; None when ok."""
    try_later: bool = False
    """True when waiting may help (Sigill was not reached), False when a person has to do something."""
    may: tuple[str, ...] = ()
    """What the system may do: stamp, seal, read, record. Empty for an API key."""

    def __bool__(self) -> bool:
        return self.ok


class _Access:
    """Fifteen minutes of access at a time, shared by all threads. Renewed after ten, so a short outage is never noticed."""

    def __init__(self, key: SystemKey, http: httpx.Client, audience: str) -> None:
        self._key, self._http, self._audience = key, http, audience
        self._lock = threading.Lock()
        self._token: str | None = None
        self._renew_at = self._ends_at = 0.0
        self.may: tuple[str, ...] = ()

    def token(self, deadline: float | None) -> str:
        now = time.monotonic()
        token = self._token
        if token is not None and now < self._renew_at:
            return token
        if token is not None and now < self._ends_at:
            # Still good. One thread renews it; when that fails the work goes on, and it is tried again in a while. It gets
            # a part of the time only, so that the call it is for can still be made.
            if self._lock.acquire(blocking=False):
                try:
                    return self._fetch(now + (5.0 if deadline is None else min(5.0, max(deadline - now, 0.0) / 3)))
                except SigillUnreachable as e:
                    self._renew_at = min(now + 30, self._ends_at)
                    _log.warning("Sigill: access was not renewed, and is good for %d more seconds: %s",
                                 self._ends_at - now, e)
                finally:
                    self._lock.release()
            return token
        if not self._lock.acquire(timeout=-1 if deadline is None else max(deadline - now, 0.0)):
            raise SigillUnreachable("Sigill did not answer in time.")
        try:
            # Another thread may have got it while this one waited.
            return self._token if self._token is not None and time.monotonic() < self._renew_at else self._fetch(deadline)
        finally:
            self._lock.release()

    def forget(self, token: str | None = None) -> None:
        # No lock: a thread that is asking for access holds it for as long as that takes.
        if token is None or self._token == token:
            self._renew_at = self._ends_at = 0.0

    def _fetch(self, deadline: float | None) -> str:
        asked = time.monotonic()
        # Built by hand: whatever the client sends by default (an old API key, say) does not belong here.
        request = self._http.build_request("POST", "/oauth/token", data={
            "grant_type": "client_credentials",
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": self._key.signed_request(self._audience)})
        request.headers.pop("Authorization", None)
        try:
            resp = _send_by(self._http, request, deadline, auth=None, follow_redirects=False)
        except (httpx.TransportError, httpx.DecodingError) as e:
            raise SigillUnreachable(f"Sigill could not be reached ({type(e).__name__}).", request=request) from e
        answer = _json(resp)
        if resp.status_code == 200 and isinstance(answer.get("access_token"), str):
            try:
                seconds = float(answer.get("expires_in", 900))
            except (TypeError, ValueError):
                seconds = 900.0
            self._token, self._renew_at, self._ends_at = answer["access_token"], asked + seconds * 2 / 3, asked + seconds - 15
            self.may = tuple(str(answer.get("scope") or "").split())
            return self._token
        # Only Sigill's own "no" is a no. Anything else is on our side, or on the way: try later.
        if resp.status_code in (400, 401) and isinstance(answer.get("error"), str):
            self._token = None
            raise SigillKeyRefused(str(answer.get("error_description") or answer["error"]))
        raise SigillBusy(f"Sigill gave no access just now ({resp.status_code}).", resp)


class Connection:
    """The few calls the client makes, with access and patience added. Used like the ``httpx.Client`` inside it."""

    def __init__(self, http: httpx.Client, key: SystemKey | None, audience: str,
                 sleep: Callable[[float], None], checks_only: bool = False) -> None:
        self._http, self._sleep, self._checks_only = http, sleep, checks_only
        self._access = _Access(key, http, audience) if key is not None else None

    def close(self) -> None:
        self._http.close()

    def may_send(self, path: str) -> None:
        if self._checks_only and not path.startswith(CHECKS):
            raise SigillKeyRefused(NO_KEY)

    def get(self, path: str, **kwargs: Any) -> httpx.Response:
        return self._send("GET", path, **kwargs)

    def post(self, path: str, **kwargs: Any) -> httpx.Response:
        return self._send("POST", path, **kwargs)

    def access_token(self) -> str:
        if self._checks_only:
            raise SigillKeyRefused(NO_KEY)
        if self._access is None:
            raise ValueError("Only a system's own key (sgk_…) gives access tokens.")
        limit = max((v for v in self._http.timeout.as_dict().values() if v is not None), default=None)
        deadline = None if limit is None else time.monotonic() + limit
        attempt = 0
        while True:
            try:
                return self._access.token(deadline)
            except SigillUnreachable as e:
                if attempt == len(RETRY_DELAYS):
                    raise
                pause = _retry_after(getattr(e, "response", None))
                if pause is None:
                    pause = RETRY_DELAYS[attempt] * random.uniform(0.5, 1.0)
                if deadline is not None and deadline - time.monotonic() <= pause:
                    raise
                self._sleep(pause)
                attempt += 1

    def renew(self) -> bool:
        """Drops the access held, so the next call asks for new. False for an API key, which has none."""
        if self._access is None:
            return False
        self._access.forget()
        return True

    def stream(self, method: str, path: str, *, timeout: float, headers: dict, **kwargs: Any) -> Any:
        """One attempt: whoever streams has a deadline and a way of trying again of its own."""
        self.may_send(path)
        if self._access is not None:
            headers = {**headers, "Authorization": f"Bearer {self._access.token(time.monotonic() + timeout)}"}
        return self._http.stream(method, path, timeout=timeout, headers=headers, **kwargs)

    def _send(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        self.may_send(path)
        # Built once, so that every attempt is the same request, byte for byte. A request that makes something carries a
        # key of its own: however often it is sent, Sigill makes one timestamp or seal, and counts one.
        request = self._http.build_request(method, path, **kwargs)
        if method == "POST":
            request.headers.setdefault("Idempotency-Key", secrets.token_hex(16))
        allowed = request.extensions.get("timeout") or {}
        limit = max((v for v in allowed.values() if v is not None), default=None)
        deadline = None if limit is None else time.monotonic() + limit
        renewed, attempt, waited = False, 0, 0.0
        while True:
            resp: httpx.Response | None = None
            error: Exception | None = None
            try:
                if self._access is not None:
                    token = self._access.token(deadline)
                    request.headers["Authorization"] = f"Bearer {token}"
                request.extensions["timeout"] = dict(allowed)
                resp = _send_by(self._http, request, deadline)
            except SigillUnreachable as e:
                error = e
            except (httpx.TransportError, httpx.DecodingError) as e:
                error = SigillUnreachable(f"Sigill could not be reached ({type(e).__name__}).", request=request)
                error.__cause__ = e
            if resp is not None:
                if resp.status_code == 401:
                    if self._checks_only:
                        raise SigillKeyRefused(NO_KEY)
                    if self._access is None:
                        raise ApiKeyRefused(resp)
                    if renewed:
                        raise SigillKeyRefused("Sigill does not take this key any more. Was the system disconnected?")
                    if attempt == len(RETRY_DELAYS):
                        raise SigillBusy("Sigill did not let the call in, and it was the last try.", resp)
                    # Not done, since nobody was let in: ask for new access, once. A key that was disconnected is told so there.
                    renewed = True
                    attempt += 1
                    self._access.forget(token)
                    continue
                if self._access is not None and resp.status_code == 403 and _json(resp).get("code") == "system_may_not":
                    raise SigillKeyRefused("This system may not do that. An owner chooses what it may do when connecting it.")
                if not retryable(resp):
                    return resp
            pause = _retry_after(resp if resp is not None else getattr(error, "response", None))
            if pause is None and attempt < len(RETRY_DELAYS):
                pause = RETRY_DELAYS[attempt] * random.uniform(0.5, 1.0)
            if attempt == len(RETRY_DELAYS) or waited >= RETRY_BUDGET or deadline is not None and deadline - time.monotonic() <= pause:
                if error is not None:
                    raise error
                # A 502 with a body is an answer: every timestamp service failed. The caller tells.
                if resp.status_code in _BUSY and not (resp.status_code == 502 and "failures" in _json(resp)):
                    raise SigillBusy(f"Sigill is busy or away ({resp.status_code}).", resp)
                return resp
            pause = min(pause, RETRY_BUDGET - waited)
            self._sleep(pause)
            waited += pause
            attempt += 1

    def check(self) -> ConnectionCheck:
        if self._checks_only:
            return self._not(ConnectionCheck(False, NO_KEY))
        try:
            if self._access is not None:
                self._access.token(time.monotonic() + 5.0)
                return ConnectionCheck(True, may=self._access.may)
            resp = _send_by(self._http, self._http.build_request("GET", "/seal/certificates"), time.monotonic() + 5.0)
            if resp.status_code in (401, 403):
                return self._not(ConnectionCheck(False, "Sigill does not take this API key."))
            if resp.status_code != 200:
                return self._not(ConnectionCheck(False, f"Sigill is busy or away ({resp.status_code}).", try_later=True))
            return ConnectionCheck(True)
        except SigillKeyRefused as e:
            return self._not(ConnectionCheck(False, str(e)))
        except Exception as e:  # noqa: BLE001 — a check at startup never stops the program
            words = str(e) if isinstance(e, SigillUnreachable) else f"Sigill could not be reached ({type(e).__name__})."
            return self._not(ConnectionCheck(False, words, try_later=True))

    @staticmethod
    def _not(found: ConnectionCheck) -> ConnectionCheck:
        _log.warning("Sigill is not ready: %s", found.problem)
        return found


def is_system_key(key: str) -> bool:
    """Also when something was pasted along with it (a quote mark, the variable's name): that is told as not a whole key,
    and never sent as if it were an API key."""
    return KEY_PREFIX in key and not key.startswith("eyJ")  # a login token, which may have those letters by chance


def key_from(api_key: str | None, http_client: httpx.Client | None) -> str | None:
    """What to sign in with: what was given, else SIGILL_KEY. A client that brings its own Authorization keeps it."""
    if api_key is not None:
        return api_key.strip()
    if http_client is not None and "Authorization" in http_client.headers:
        return None
    key = os.environ.get(KEY_VARIABLE, "").strip()
    if not key:
        raise ValueError(NO_KEY)
    SystemKey(key)  # raises unless it is one: what is in SIGILL_KEY is never sent as if it were an API key
    return key
