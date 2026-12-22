import httpx
import pytest

from veltrix_cli.errors import NetworkError
from veltrix_cli.net import SafeHttpClient, check_public_url
from veltrix_cli.sanitize import clean_text

PUBLIC = {"rdap.example": ["93.184.215.14"], "other.example": ["93.184.215.15"], "evil.example": ["10.0.0.5"]}


def resolve(host: str) -> list[str]:
    return PUBLIC[host]


@pytest.mark.parametrize(
    "url",
    [
        "http://rdap.example/x",
        "https://user:pw@rdap.example/x",
        "https://rdap.example:8443/x",
        "https://evil.example/x",
        "https://127.0.0.1/x",
        "https://[::1]/x",
        "file:///etc/passwd",
    ],
)
def test_refused_urls(url: str) -> None:
    with pytest.raises(NetworkError):
        check_public_url(url, resolve)


def test_public_url_allowed() -> None:
    assert check_public_url("https://rdap.example/domain/x", resolve) == "rdap.example"


def client(handler, **kwargs) -> SafeHttpClient:  # type: ignore[no-untyped-def]
    return SafeHttpClient(
        timeout=5, user_agent="test", min_interval=0, resolve=resolve, transport=httpx.MockTransport(handler), **kwargs
    )


def test_json_and_status() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["user-agent"] == "test"
        if request.url.path == "/ok":
            return httpx.Response(200, json={"a": 1})
        return httpx.Response(404)

    http = client(handler)
    assert http.get_json("https://rdap.example/ok").data == {"a": 1}
    missing = http.get_json("https://rdap.example/missing")
    assert missing.status == 404 and missing.data is None


@pytest.mark.parametrize("location", ["http://other.example/x", "https://evil.example/x", "https://10.0.0.1/x"])
def test_redirects_are_rechecked(location: str) -> None:
    http = client(lambda request: httpx.Response(302, headers={"location": location}))
    with pytest.raises(NetworkError):
        http.get_json("https://rdap.example/start")


def test_safe_redirect_followed_and_loop_bounded() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "rdap.example":
            return httpx.Response(301, headers={"location": "https://other.example/final"})
        return httpx.Response(200, json=[1])

    response = client(handler).get_json("https://rdap.example/start")
    assert response.url == "https://other.example/final" and response.data == [1]
    loop = client(lambda request: httpx.Response(302, headers={"location": "/again"}))
    with pytest.raises(NetworkError, match="too many redirects"):
        loop.get_json("https://rdap.example/start")


def test_size_limit_and_invalid_json() -> None:
    big = client(lambda request: httpx.Response(200, content=b'"' + b"x" * 2000 + b'"'), max_bytes=1000)
    with pytest.raises(NetworkError, match="larger"):
        big.get_json("https://rdap.example/big")
    # a plugin may raise the limit for one request, but never past the ceiling
    assert big.get_json("https://rdap.example/big", max_bytes=5000, timeout=30).status == 200
    huge = client(lambda request: httpx.Response(200, content=b"x" * 21_000_000))
    with pytest.raises(NetworkError, match="20000000"):
        huge.get_json("https://rdap.example/huge", max_bytes=10**9)
    with pytest.raises(NetworkError, match="invalid JSON"):
        client(lambda request: httpx.Response(200, content=b"{oops")).get_json("https://rdap.example/x")


def test_pacing_per_host() -> None:
    waits: list[float] = []
    http = SafeHttpClient(
        timeout=5,
        user_agent="t",
        min_interval=5,
        resolve=resolve,
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})),
        sleep=waits.append,
    )
    http.get_json("https://rdap.example/1")
    http.get_json("https://rdap.example/2")
    http.get_json("https://other.example/1")
    assert len(waits) == 1 and 0 < waits[0] <= 5


def test_clean_text() -> None:
    assert clean_text("a\x1b[31mb\x1b[0m\nc\u202ed\x07") == "ab c d"
    assert len(clean_text("x" * 5000)) == 4000
