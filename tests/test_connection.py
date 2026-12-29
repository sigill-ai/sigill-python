"""The system's own key, and what happens when Sigill does not answer."""
from __future__ import annotations

import base64
import gzip
import json
import logging
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import httpx
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from sigill_sdk import AgentRunBundle, SigillBusy, SigillClient, SigillError, SigillKeyRefused, SigillUnreachable
from sigill_sdk import _connection, _token_cli

SYSTEM = "0f8b7c1e-5a34-4d0e-9a57-3f0b1c2d4e5f"
PRIVATE = ec.derive_private_key(12345678901234567890, ec.SECP256R1())
KEY = "sgk_" + base64.urlsafe_b64encode(
    bytes.fromhex(SYSTEM.replace("-", "")) + (12345678901234567890).to_bytes(32, "big")).decode().rstrip("=")
CERT = "5f498b84-65e2-404c-8791-65d70e3f385b"
BASE = "https://api.sigill.test"


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class Sigill:
    """Stands in for the service. ``script`` holds what the next calls get: a status, a response or an exception."""

    def __init__(self) -> None:
        self.asked: list[dict] = []
        self.calls: list[httpx.Request] = []
        self.token_script: list = []
        self.script: list = []
        self.live: set[str] = set()

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/oauth/token":
            assert "Authorization" not in request.headers
            form = dict(httpx.QueryParams(request.content.decode()))
            self.asked.append(form)
            if self.token_script:
                return self._next(self.token_script)
            token = f"access-{len(self.asked)}"
            self.live.add(token)
            return httpx.Response(200, json={"access_token": token, "expires_in": 900, "scope": "stamp seal"})
        self.calls.append(request)
        if self.script:
            return self._next(self.script)
        if request.headers["Authorization"].split()[1] not in self.live:
            return httpx.Response(401)
        return httpx.Response(200, content=b"proof")

    @staticmethod
    def _next(script: list) -> httpx.Response:
        what = script.pop(0)
        if isinstance(what, Exception):
            raise what
        return what if isinstance(what, httpx.Response) else httpx.Response(what)


@pytest.fixture
def sigill() -> Sigill:
    return Sigill()


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """A clock that only moves when the SDK waits, or a test moves it."""
    now = [1000.0]
    # The SDK's own view of the clock only: the real one must keep going for everything else.
    monkeypatch.setattr(_connection, "time", SimpleNamespace(monotonic=lambda: now[0], time=time.time))

    def sleep(seconds: float) -> None:
        now[0] += seconds
    monkeypatch.setattr("sigill_sdk._client._retry_sleep", sleep)
    return now


def _client(sigill: Sigill, key: str | None = KEY, **options) -> SigillClient:
    return SigillClient(key, http_client=httpx.Client(transport=httpx.MockTransport(sigill), base_url=BASE, timeout=30),
                        **options)


def _seal(client: SigillClient) -> bytes:
    return client.seal_cades(b"a document", CERT)


# ---------------------------------------------------------------- the key

def test_the_key_signs_a_short_request_and_is_never_sent(sigill, clock) -> None:
    assert _seal(_client(sigill)) == b"proof"
    form = sigill.asked[0]
    assert form["grant_type"] == "client_credentials"
    head, body, signature = form["client_assertion"].split(".")
    claims, raw = json.loads(_unb64(body)), _unb64(signature)
    assert json.loads(_unb64(head))["alg"] == "ES256"
    assert (claims["iss"], claims["sub"], claims["aud"]) == (SYSTEM, SYSTEM, BASE)
    PRIVATE.public_key().verify(encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")),
                                f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
    sent = json.dumps(sigill.asked) + "".join(str(r.headers) + r.content.decode() for r in sigill.calls)
    assert KEY not in sent and KEY[4:] not in sent


def test_the_key_is_read_from_the_environment(sigill, monkeypatch) -> None:
    monkeypatch.setenv("SIGILL_KEY", f" {KEY}\n")
    assert _seal(_client(sigill, None)) == b"proof"
    assert _seal(_client(sigill, f" {KEY} ")) == b"proof" and len(sigill.asked) == 2
    for bad in (KEY[4:], "sigill_x"):  # never sent as if it were an API key
        monkeypatch.setenv("SIGILL_KEY", bad)
        with pytest.raises(ValueError, match="not a whole key"):
            SigillClient()
    monkeypatch.delenv("SIGILL_KEY")
    with pytest.raises(ValueError, match="SIGILL_KEY"):
        SigillClient()


def test_checking_needs_no_key_and_nothing_else_is_sent_without_one(sigill, monkeypatch) -> None:
    monkeypatch.setenv("SIGILL_KEY", KEY)  # not used
    real = httpx.Client
    monkeypatch.setattr("sigill_sdk._client.httpx.Client", lambda **o: real(transport=httpx.MockTransport(sigill), **o))
    with SigillClient.for_checking(base_url=BASE) as client:
        sigill.script = [404, httpx.Response(200, json={"cades": {"isValid": True}})]
        assert client.lookup(b"a document") is None
        client.verify_cades(b"a document", b"proof")
        assert len(sigill.calls) == 2 and not any("Authorization" in r.headers for r in sigill.calls)

        for needs_a_key in (lambda: _seal(client), lambda: client.get_evidence_record(b"a document"), client.access_token,
                            lambda: client.deliver_agent_run(AgentRunBundle(None, None, []))):
            with pytest.raises(SigillKeyRefused, match="No key"):
                needs_a_key()
        assert client.check_connection().problem.startswith("No key")
        assert len(sigill.calls) == 2 and sigill.asked == []


@pytest.mark.parametrize("bad", [KEY[:-3], KEY + "AAAA", "sgk_", KEY[:-1] + "!", "sgk_" + "A" * 64, f'"{KEY}"', f"SIGILL_KEY={KEY}"])
def test_half_a_key_is_told_at_once_and_not_repeated_in_the_message(bad: str) -> None:
    with pytest.raises(ValueError) as e:
        SigillClient(bad)
    assert "whole key" in str(e.value) and (len(bad) < 8 or bad not in str(e.value))


def test_an_api_key_still_works_and_asks_for_nothing(sigill) -> None:
    sigill.live.add("sigill_old")
    http = httpx.Client(transport=httpx.MockTransport(sigill), base_url=BASE, headers={"Authorization": "Bearer sigill_old"})
    assert _seal(SigillClient("sigill_old", http_client=http)) == b"proof"
    assert sigill.asked == []


def test_threads_share_one_access(sigill) -> None:
    client = _client(sigill)
    threads = [threading.Thread(target=_seal, args=(client,)) for _ in range(12)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert len(sigill.calls) == 12 and len(sigill.asked) == 1


# ------------------------------------------------- when Sigill does not answer

def test_making_the_client_calls_nobody() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError("called")
    SigillClient(KEY, http_client=httpx.Client(transport=httpx.MockTransport(handler), base_url=BASE))


def test_access_is_renewed_early_and_an_outage_meanwhile_is_not_noticed(sigill, clock, caplog) -> None:
    client = _client(sigill)
    _seal(client)
    clock[0] += 590
    _seal(client)
    assert len(sigill.asked) == 1
    clock[0] += 20  # past ten minutes: renewed, but Sigill gives none just now
    sigill.token_script = [503]
    with caplog.at_level(logging.WARNING, "sigill_sdk"):
        assert _seal(client) == b"proof" and _seal(client) == b"proof"
    assert len(sigill.asked) == 2 and "not renewed" in caplog.text
    clock[0] += 31
    _seal(client)
    assert len(sigill.asked) == 3 and sigill.calls[-1].headers["Authorization"] == "Bearer access-3"


def test_a_call_is_repeated_as_the_same_request(sigill, clock) -> None:
    sigill.script = [httpx.ConnectError("down"), 503, 502]
    assert _seal(_client(sigill)) == b"proof"
    assert len({r.headers["Idempotency-Key"] for r in sigill.calls}) == 1
    assert len({r.content for r in sigill.calls}) == 1 and len(sigill.calls) == 4


def test_two_calls_never_share_a_key(sigill, clock) -> None:
    client = _client(sigill)
    _seal(client), _seal(client)
    assert len({r.headers["Idempotency-Key"] for r in sigill.calls}) == 2


def test_every_new_try_for_access_is_signed_anew(sigill, clock) -> None:
    sigill.token_script = [503, httpx.ReadTimeout("slow")]
    assert _seal(_client(sigill)) == b"proof"
    assert len({f["client_assertion"] for f in sigill.asked}) == 3


@pytest.mark.parametrize("failure", [httpx.ConnectError("down"), httpx.ReadTimeout("slow"), 408, 429, 500, 502, 503, 504])
def test_it_gives_up_in_time_with_one_error(sigill, clock, failure) -> None:
    sigill.script = [failure] * 20
    began = clock[0]
    with pytest.raises(SigillUnreachable) as e:
        _seal(_client(sigill))
    assert clock[0] - began <= 10 and len(sigill.calls) == 5
    assert isinstance(e.value, SigillError) and isinstance(e.value, httpx.TransportError)
    if isinstance(failure, int):
        assert isinstance(e.value, SigillBusy) and isinstance(e.value, httpx.HTTPStatusError)
        assert e.value.response.status_code == failure


def test_the_callers_own_limit_holds_for_all_attempts_together(sigill, clock) -> None:
    http = httpx.Client(transport=httpx.MockTransport(sigill), base_url=BASE, timeout=2)
    sigill.script = [503] * 20
    began = clock[0]
    with pytest.raises(SigillUnreachable):
        _seal(SigillClient(KEY, http_client=http))
    assert clock[0] - began <= 2


def test_renewed_access_counts_as_one_of_the_five_tries(sigill, clock) -> None:
    sigill.script = [503, 503, 503, 503, 401]
    with pytest.raises(SigillUnreachable):
        _seal(_client(sigill))
    assert len(sigill.calls) == 5


def test_an_answer_that_trickles_in_is_cut() -> None:
    def drip():  # noqa: ANN202
        while True:
            time.sleep(0.02)
            yield b" "
    for slow in ("/oauth/token", "/seal/sign-hash"):
        def handler(request: httpx.Request, slow: str = slow) -> httpx.Response:
            if request.url.path == slow:
                return httpx.Response(200, content=drip())
            return httpx.Response(200, json={"access_token": "a", "expires_in": 900})
        client = SigillClient(KEY, http_client=httpx.Client(transport=httpx.MockTransport(handler), base_url=BASE, timeout=0.3))
        began = time.monotonic()
        with pytest.raises(SigillUnreachable):
            _seal(client)
        assert time.monotonic() - began < 3


def test_a_packed_answer_is_unpacked_and_an_endless_one_is_cut() -> None:
    def answer(body: object) -> SigillClient:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/oauth/token":
                return httpx.Response(200, json={"access_token": "a", "expires_in": 900})
            return httpx.Response(200, headers={"Content-Encoding": "gzip"}, content=body)
        return SigillClient(KEY, http_client=httpx.Client(transport=httpx.MockTransport(handler), base_url=BASE, timeout=0.3))

    packed = gzip.compress(b"proof")
    assert _seal(answer([packed[:9], packed[9:]])) == b"proof"

    def nothing():  # noqa: ANN202 — valid gzip that never yields a byte
        yield packed[:10]
        while True:
            time.sleep(0.01)
            yield b"\x00\x00\x00\xff\xff"  # an empty stored block
    began = time.monotonic()
    with pytest.raises(SigillUnreachable):
        _seal(answer(nothing()))
    assert time.monotonic() - began < 3
    with pytest.raises(SigillUnreachable):
        _seal(answer([b"not gzip"]))  # a list, so that every try gets the same answer


def test_a_renewal_that_hangs_leaves_time_for_the_call(sigill, clock) -> None:
    client = _client(sigill)
    _seal(client)
    clock[0] += 660

    class Hangs(httpx.MockTransport):
        def handle_request(self, request: httpx.Request) -> httpx.Response:
            if request.url.path == "/oauth/token":
                clock[0] += request.extensions["timeout"]["read"]
                raise httpx.ReadTimeout("slow")
            return super().handle_request(request)
    client._http._http._transport = Hangs(sigill)
    began = clock[0]
    assert _seal(client) == b"proof" and clock[0] - began <= 5


def test_a_wrong_api_key_is_refused_and_still_an_httpx_error(sigill) -> None:
    http = httpx.Client(transport=httpx.MockTransport(sigill), base_url=BASE, headers={"Authorization": "Bearer sigill_x"})
    with pytest.raises(SigillKeyRefused) as e:
        _seal(SigillClient("sigill_x", http_client=http))
    assert isinstance(e.value, httpx.HTTPStatusError) and e.value.response.status_code == 401
    assert len(sigill.calls) == 1


def test_retry_after_is_followed(sigill, clock) -> None:
    sigill.script = [httpx.Response(429, headers={"Retry-After": "3"})]
    began = clock[0]
    _seal(_client(sigill))
    assert clock[0] - began == 3


def test_a_refused_key_is_told_apart_and_never_tried_again(sigill, clock) -> None:
    sigill.token_script = [httpx.Response(401, json={"error": "invalid_client", "error_description": "It was disconnected."})]
    with pytest.raises(SigillKeyRefused, match="disconnected"):
        _seal(_client(sigill))
    assert len(sigill.asked) == 1 and sigill.calls == []


def test_a_no_from_something_on_the_way_is_not_a_refused_key(sigill, clock) -> None:
    sigill.token_script = [httpx.Response(403, text="<html>proxy</html>")] * 20
    with pytest.raises(SigillUnreachable):
        _seal(_client(sigill))


def test_lost_access_is_asked_for_again_once(sigill, clock) -> None:
    client = _client(sigill)
    _seal(client)
    sigill.live.clear()
    assert _seal(client) == b"proof" and len(sigill.asked) == 2
    sigill.script = [401] * 20
    with pytest.raises(SigillKeyRefused):
        _seal(client)
    assert len(sigill.asked) == 3


def test_what_a_system_may_not_do_is_said(sigill, clock) -> None:
    sigill.script = [httpx.Response(403, json={"code": "system_may_not", "may": "stamp"})]
    with pytest.raises(SigillKeyRefused, match="may not"):
        _seal(_client(sigill))
    assert len(sigill.calls) == 1


def test_the_check_at_startup_never_raises(sigill, caplog) -> None:
    client = _client(sigill)
    found = client.check_connection()
    assert found and found.may == ("stamp", "seal")
    for answer, later in ((httpx.ConnectError("down"), True), (503, True), (ValueError("odd"), True),
                          (httpx.Response(401, json={"error": "invalid_client"}), False)):
        sigill.token_script = [answer]
        caplog.clear()
        found = _client(sigill).check_connection()
        assert not found and found.try_later is later and found.problem
        assert "not ready" in caplog.text


def test_importing_the_sdk_needs_no_extra() -> None:
    subprocess.run([sys.executable, "-c", "import sigill_sdk"], check=True, timeout=60)


def test_an_api_key_still_works_and_says_when_it_stops(caplog) -> None:
    for key, told in (("old-key", True), ("eyJ.login.token", False), (KEY, False)):
        caplog.clear()
        SigillClient(key)
        assert ("31 January 2027" in caplog.text) is told and key not in caplog.text


# ------------------------------------------------- access for other tools

def test_access_for_other_tools_is_given_and_tried_again(sigill, clock) -> None:
    sigill.token_script = [503, httpx.ConnectError("away")]
    client = _client(sigill)
    assert client.access_token() == "access-3" == client.access_token()
    sigill.token_script = [httpx.Response(401, json={"error": "invalid_client"})]
    with pytest.raises(SigillKeyRefused):
        _client(sigill).access_token()
    sigill.token_script = [503] * 9
    with pytest.raises(SigillUnreachable):
        _client(sigill).access_token()
    assert len(sigill.token_script) == 4  # five tries, then it is told


def test_access_for_other_tools_keeps_to_the_time_given_and_the_wait_asked_for(sigill, clock) -> None:
    sigill.token_script = [httpx.Response(429, headers={"Retry-After": "3"})]
    start = clock[0]
    assert _client(sigill).access_token() == "access-2"
    assert clock[0] - start == 3
    sigill.token_script = [503] * 5
    client = SigillClient(KEY, http_client=httpx.Client(transport=httpx.MockTransport(sigill), base_url=BASE, timeout=0.1))
    start = clock[0]
    with pytest.raises(SigillUnreachable):
        client.access_token()
    assert clock[0] - start <= 0.1


def test_the_command_prints_access_and_nothing_else(sigill, monkeypatch, capsys) -> None:
    monkeypatch.setattr("sys.argv", ["sigill-access-token"])
    monkeypatch.setattr(_token_cli, "SigillClient", lambda: _client(sigill))
    assert _token_cli.main() == 0
    assert capsys.readouterr() == ("access-1\n", "")
    sigill.token_script = [httpx.Response(401, json={"error": "invalid_client", "error_description": "Disconnected."})]
    assert _token_cli.main() == 1
    assert capsys.readouterr() == ("", "Disconnected.\n")
    monkeypatch.setattr(_token_cli, "SigillClient", lambda: _client(sigill, "sigill_old"))
    assert _token_cli.main() == 1 and capsys.readouterr().out == ""
