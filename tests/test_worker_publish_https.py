"""Offline transport regressions using the standard-library HTTP parser."""

import errno
import io
from types import SimpleNamespace

import pytest

from agent_platform import worker_publish_io as transport


@pytest.fixture
def wire(monkeypatch):
    class Peer(io.BytesIO):
        def read1(self, size):
            if state.slow:
                # A drip-fed body crosses the overall deadline without any
                # individual read taking five seconds.
                state.now += 2
                if state.now >= 5:
                    state.interrupt()
                    return b""
            state.reads += 1
            return super().read(min(size, 4))

    class Watchdog:
        def shutdown(self, how):
            assert how == transport.socket.SHUT_RDWR
            state.interrupted = True

        def close(self):
            state.watchdog_closed = True

    class Channel:
        def connect(self, address):
            state.detached = False
            assert address == state.peer

        def getpeername(self):
            return state.peername

        def settimeout(self, seconds):
            if state.detached:
                raise OSError(errno.EBADF, "simulated closed descriptor")
            assert 0 < seconds <= 5

        def dup(self):
            return Watchdog()

        def sendall(self, request):
            if request.startswith((b"GET ", b"POST ", b"DELETE ")):
                state.requests += 1
                state.routes.append(request.split(b" ", 2)[:2])

        def makefile(self, mode):
            assert mode == "rb"
            return Peer(
                next(state.responses) if hasattr(state, "responses") else state.response
            )

        def close(self):
            state.detached = True

    class Context:
        def load_default_certs(self):
            state.ca_loaded = True

        def wrap_socket(self, raw, *, server_hostname):
            assert server_hostname == "api.github.com" and state.ca_loaded
            return raw

    class Timer:
        def __init__(self, interval, callback):
            assert interval == 5
            state.interrupt = callback

        def start(self):
            pass

        def cancel(self):
            state.timer_cancelled = True

        def join(self, timeout):
            assert timeout == 1

    def socket_factory(family, kind, protocol):
        assert (family, kind, protocol) == (
            transport.socket.AF_INET,
            transport.socket.SOCK_STREAM,
            transport.socket.IPPROTO_TCP,
        )
        state.detached = False
        return Channel()

    state = SimpleNamespace(
        now=0,
        peer=("140.82.112.6", 443),
        peername=("140.82.112.6", 443),
        slow=False,
        interrupted=False,
        detached=False,
        reads=0,
        requests=0,
        routes=[],
        timer_cancelled=False,
        watchdog_closed=False,
        ca_loaded=False,
    )
    monkeypatch.setattr(transport.ssl, "SSLContext", lambda protocol: Context())
    monkeypatch.setattr(transport.socket, "socket", socket_factory)
    monkeypatch.setattr(transport.threading, "Timer", Timer)
    monkeypatch.setattr(transport.time, "monotonic", lambda: state.now)
    return state


def exchange(limit=1024):
    return transport.HTTPS.homelab("140.82.112.6").exchange(
        "GET",
        "/app",
        None,
        None,
        limit=limit,
    )


@pytest.mark.parametrize("connection", [b"close", b"keep-alive"])
@pytest.mark.parametrize("chunked", [False, True])
def test_http_response_lifetime(wire, connection, chunked):
    body = b'{"publisher":"worker01"}'
    framing = b"Content-Length: 24 \t"
    if chunked:
        framing = b"Transfer-Encoding: chunked"
        body = b'e\r\n{"publisher":"\r\na\r\nworker01"}\r\n0\r\n\r\n'
    wire.response = (
        b"HTTP/1.1 200 OK\r\nConnection: "
        + connection
        + (b"\r\n" + framing + b"\r\n\r\n" + body)
    )
    assert exchange() == (200, {"publisher": "worker01"})
    assert wire.reads > 1 and wire.requests == 1
    assert wire.detached and wire.timer_cancelled and wire.watchdog_closed


def test_close_delimited_body(wire):
    wire.response = b'HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{"ok":true}'
    assert exchange() == (200, {"ok": True})


def test_watchdog_interrupts_drip_feed_after_the_total_deadline(wire):
    wire.response = b'HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{"slow":true}'
    wire.slow = True
    with pytest.raises(transport.ExchangeFailure, match="^publisher_blocked$") as exc:
        exchange()
    assert exc.value.reason == transport.FailureReason.TIMEOUT
    assert wire.reads == 2 and wire.interrupted
    assert wire.timer_cancelled and wire.watchdog_closed and wire.requests == 1


@pytest.mark.parametrize(
    "response,limit",
    [
        (b"200 OK\r\nContent-Length: 100\r\n\r\n{}", 128),
        (b"200 OK\r\nContent-Length: 2, 2\r\n\r\n{}", 128),
        (
            b"200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"2\r\n{}\r\n0\r\n\r\n",
            128,
        ),
        (b"200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n", 128),
        (b"200 OK\r\nContent-Length: 2\r\n\r\n{}", 1),
        (b"200 OK\r\n\r\n{}", 1),
        (b"200 OK\r\nLocation: https://invalid.test\r\n\r\n{}", 128),
        (b"200 OK\r\nLink: <https://invalid.test>\r\n\r\n{}", 128),
        (b"200 OK\r\nX-Large: " + b"x" * 32768 + b"\r\n\r\n{}", 128),
        (b'200 OK\r\n\r\n{"x":1,"x":2}', 128),
        (b'200 OK\r\n\r\n{"x":', 128),
        (b"302 Found\r\n\r\n{}", 128),
    ],
)
def test_invalid_responses_fail_closed(wire, response, limit):
    wire.response = b"HTTP/1.1 " + response
    with pytest.raises(transport.ExchangeFailure, match="^publisher_blocked$") as exc:
        exchange(limit)
    assert exc.value.reason == (
        transport.FailureReason.STATUS
        if response.startswith(b"302")
        else transport.FailureReason.RESPONSE
    )
    assert wire.timer_cancelled and wire.watchdog_closed and wire.requests == 1


def test_wrong_connected_peer_is_rejected_before_tls_or_http(wire):
    wire.peername = ("140.82.112.7", 443)
    with pytest.raises(transport.Blocked):
        exchange()
    assert not wire.requests


def test_request_guard_runs_after_tls_and_before_sending(wire):
    def expired():
        assert wire.ca_loaded
        raise transport.Blocked()

    client = transport.HTTPS.homelab("140.82.112.6", before_request=expired)
    with pytest.raises(transport.Blocked):
        client.exchange("POST", "/test", {"test": True}, None)
    assert not wire.requests


def test_standard_blob_creation_location_and_readback(wire):
    import base64
    import time

    from agent_platform import worker_publish_artifact as art
    from agent_platform import worker_publisher as pub

    blob = b"synthetic Standard publisher fixture"
    oid = art.oid("blob", blob)
    route = pub.ROOT + "/git/blobs/" + oid
    created = art.encoded({"sha": oid})
    readback = art.encoded(
        {"sha": oid, "encoding": "base64", "content": base64.b64encode(blob).decode()}
    )
    wire.responses = iter(
        [
            b"HTTP/1.1 201 Created\r\nLocation: https://api.github.com"
            + route.encode()
            + b"\r\nConnection: close\r\n\r\n"
            + created,
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + readback,
        ]
    )
    job = {
        "issue": 238,
        "ref": "refs/heads/feature/issue-238-fixture",
        "installation_id": 1,
        "bot_login": "fixture[bot]",
        "pr": None,
        "expires": int(time.time()) + 60,
    }
    client = pub.Client(
        job,
        {oid: ("blob", blob)},
        transport.HTTPS.homelab(wire.peer[0], standard_creation=True),
    )
    assert client.upload(oid) == bytes.fromhex(oid)
    assert wire.routes == [
        [b"POST", route.rsplit("/", 1)[0].encode()],
        [b"GET", route.encode()],
    ]


@pytest.mark.parametrize(
    "reply,reason,detail,status",
    [
        (
            b"201 Created\r\nLocation: https://api.github.com@invalid.test/resource\r\n\r\n{}",
            "invalid_response",
            "location",
            201,
        ),
        (
            b"201 Created\r\nLocation: x\r\nLocation: y\r\n\r\n{}",
            "invalid_response",
            "location",
            201,
        ),
        (
            b"201 Created\r\nLocation: x\r\n y\r\n\r\n{}",
            "invalid_response",
            "location",
            201,
        ),
        (
            b"201 Created\r\nLink: <https://api.github.com>\r\n\r\n{}",
            "invalid_response",
            "headers",
            201,
        ),
        (
            b"302 Found\r\nLocation: https://api.github.com\r\n\r\n{}",
            "unexpected_status",
            None,
            302,
        ),
        (b"201 Created\r\n\r\n{", "invalid_response", "body_json", 201),
        (
            b"201 Created\r\nContent-Length: 3\r\n\r\n{}",
            "invalid_response",
            "framing",
            201,
        ),
        (
            b"201 Created\r\nContent-Length: 1025\r\n\r\n{}",
            "invalid_response",
            "size",
            201,
        ),
        (
            b"201 Created\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            "invalid_response",
            "framing",
            201,
        ),
        (
            (
                b"201 Created\r\nContent-Length: 2\r\n"
                b"Transfer-Encoding: chunked\r\n\r\n"
                b"2\r\n{}\r\n0\r\n\r\n"
            ),
            "invalid_response",
            "framing",
            201,
        ),
        (
            b"201 Created\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n",
            "invalid_response",
            "framing",
            201,
        ),
    ],
)
def test_standard_wire_rejects_bad_creation_response(
    wire, reply, reason, detail, status
):
    from agent_platform import worker_publisher as pub

    wire.response = b"HTTP/1.1 " + reply
    client = transport.HTTPS.homelab(wire.peer[0], standard_creation=True)
    with pytest.raises(transport.ExchangeFailure) as exc:
        client.exchange("POST", pub.ROOT + "/git/blobs", {}, None, limit=1024)
    assert (exc.value.reason, exc.value.detail, exc.value.status) == (
        reason,
        detail,
        status,
    )
    assert wire.requests == 1


@pytest.mark.parametrize(
    "method,path,identity,allowed",
    [
        ("POST", "/git/blobs", "a" * 40, True),
        ("POST", "/git/trees", "a" * 40, True),
        ("POST", "/git/commits", "a" * 40, True),
        ("POST", "/pulls", "42", True),
        ("POST", "/git/blobs", "b" * 40, False),
        ("POST", "/git/blobs", "a" * 40 + "?extra=1", False),
        ("POST", "/app/installations/1/access_tokens", "42", False),
        ("DELETE", "/installation/token", "42", False),
        ("GET", "/git/blobs", "a" * 40, False),
    ],
)
def test_location_is_exact_standard_creation_metadata(
    wire, method, path, identity, allowed
):
    from agent_platform import worker_publisher as pub

    if path.startswith(("/git/", "/pulls")):
        path = pub.ROOT + path
    wire.response = (
        b"HTTP/1.1 201 Created\r\nLocation: https://api.github.com"
        + (path + "/" + identity).encode()
        + b'\r\n\r\n{"sha":"'
        + b"a" * 40
        + b'","number":42}'
    )
    client = transport.HTTPS.homelab(wire.peer[0], standard_creation=True)
    if allowed:
        assert client.exchange(method, path, None, None)[0] == 201
    else:
        with pytest.raises(transport.ExchangeFailure) as exc:
            client.exchange(method, path, None, None)
        assert exc.value.detail == "location"
    assert wire.requests == 1
    hardened = transport.HTTPS.homelab(wire.peer[0])
    with pytest.raises(transport.ExchangeFailure):
        hardened.exchange(method, path, None, None)
    assert wire.requests == 2


def test_standard_revoke_bad_framing_keeps_token_and_does_not_retry(wire):
    from agent_platform import worker_publisher as pub

    client = pub.Client(
        {}, {}, transport.HTTPS.homelab(wire.peer[0], standard_creation=True)
    )
    client.token = "FIXTURE_TOKEN"
    wire.response = b"HTTP/1.1 204 No Content\r\nContent-Length: 1\r\n\r\nX"
    with pytest.raises(pub.PublicationFailure) as exc:
        client.revoke()
    assert exc.value.stage == pub.FailureStage.REVOKE
    assert (exc.value.status, exc.value.detail) == (204, "framing")
    assert client.token == "FIXTURE_TOKEN" and wire.requests == 1


@pytest.mark.parametrize("kind", ["tree", "commit"])
@pytest.mark.parametrize("revoke_status", [b"204 No Content", b"503 Unavailable"])
def test_standard_accepted_object_post_then_blocking_readback(
    wire, kind, revoke_status
):
    import time

    from agent_platform import standard_publisher as standard
    from agent_platform import worker_publish_artifact as art
    from agent_platform import worker_publisher as pub

    blob_oid = art.oid("blob", b"synthetic object lifecycle\n")
    tree = b"100644 fixture.md\x00" + bytes.fromhex(blob_oid)
    tree_oid = art.oid("tree", tree)
    parent = "a" * 40
    identity = "Fixture <fixture@example.invalid> 1700000000 +0000"
    commit = (
        f"tree {tree_oid}\nparent {parent}\nauthor {identity}\n"
        f"committer {identity}\n\nSynthetic object lifecycle\n"
    ).encode()
    head = art.oid("commit", commit)
    oid = tree_oid if kind == "tree" else head
    collection = pub.ROOT + "/git/" + kind + "s"
    resource = collection + "/" + oid
    missing = (
        b'HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n{"message":"Not Found"}'
    )
    readback = missing if kind == "commit" else missing.replace(b'"Not Found"', b"null")
    wire.responses = iter(
        [
            missing,
            b"HTTP/1.1 201 Created\r\nLocation: https://api.github.com"
            + resource.encode()
            + b"\r\nConnection: close\r\n\r\n"
            + art.encoded({"sha": oid}),
            readback,
            b"HTTP/1.1 " + revoke_status + b"\r\nConnection: close\r\n\r\n",
        ]
    )
    job = {
        "id": "1" * 32,
        "issue": 241,
        "ref": "refs/heads/feature/issue-241-fixture",
        "installation_id": 1,
        "bot_login": "fixture[bot]",
        "pr": None,
        "head": head,
        "tree": tree_oid,
        "artifact_sha256": "1" * 64,
        "expires": int(time.time()) + 60,
    }
    client = standard.StandardClient(
        job,
        {
            blob_oid: ("blob", b"synthetic object lifecycle\n"),
            tree_oid: ("tree", tree),
            head: ("commit", commit),
        },
        transport.HTTPS.homelab(wire.peer[0], standard_creation=True),
    )

    def observe(tip):
        assert tip is None

    def mint():
        client.token = "SYNTHETIC_TOKEN"
        return b"token_issued"

    def workflows(inventory):
        assert inventory == []
        client.known_objects = {blob_oid} if kind == "tree" else {blob_oid, tree_oid}

    client.app = lambda: None
    client.observe = observe
    client.mint = mint
    client.workflows = workflows
    records = []
    claim = {key: job[key] for key in ("ref", "issue", "head")}
    claim.update(phase="CLAIM", job=job["id"])
    journal = SimpleNamespace(
        claim=lambda job: records.append(claim), append=records.append
    )

    with pytest.raises(pub.PublicationFailure) as exc:
        standard.publish(
            job,
            [blob_oid, tree_oid, head],
            [],
            client,
            "SYNTHETIC_JWT",
            journal,
            lambda: None,
        )
    assert standard.diagnostic(exc.value) == {
        "stage": "object_readback",
        "reason": "unexpected_status" if kind == "commit" else "invalid_response",
        "http_status": 404,
        "operation": "object",
        "kind": kind,
        "oid": oid,
        **({"response_check": "response_schema"} if kind == "tree" else {}),
    }
    expected = standard.pre_ref_records(claim, oid)
    if revoke_status == b"204 No Content":
        assert records == expected
        assert client.token is None and exc.value.__cause__ is None
    else:
        assert records == expected[:-1]
        assert standard.diagnostic(exc.value.__cause__) == {
            "stage": "token_revoke",
            "reason": "unexpected_status",
            "http_status": 503,
            "operation": "revoke",
        }
    assert client.jwt is None
    assert wire.routes == [
        [b"GET", resource.encode()],
        [b"POST", collection.encode()],
        [b"GET", resource.encode()],
        [b"DELETE", b"/installation/token"],
    ]


@pytest.mark.parametrize(
    ("response", "check"),
    [
        (b"Content-Length: 2097153\r\n\r\n", "size"),
        (b'Connection: close\r\n\r\n{"sha":"abc","sha":"def"}', "body_json"),
        (b"Content-Length: 2\r\n\r\n{", "framing"),
    ],
)
def test_standard_recursive_tree_enforces_existing_transport_bounds(
    wire, response, check
):
    import time

    from agent_platform import standard_publisher as standard
    from agent_platform import worker_publisher as pub

    head = "1" * 40
    job = {
        "head": head,
        "pr": None,
        "issue": 241,
        "installation_id": 1,
        "bot_login": "fixture[bot]",
        "ref": "refs/heads/feature/issue-241-fixture",
        "expires": int(time.time()) + 60,
    }
    wire.response = b"HTTP/1.1 200 OK\r\n" + response
    client = standard.StandardClient(
        job,
        {head: ("commit", b"fixture")},
        transport.HTTPS.homelab(wire.peer[0], standard_creation=True),
    )
    client.token = "FIXTURE_TOKEN"
    route = pub.ROOT + "/git/trees/" + head + "?recursive=1"
    with pytest.raises(transport.ExchangeFailure) as error:
        client._call("GET", route)
    assert error.value.reason == transport.FailureReason.RESPONSE
    assert error.value.detail == check
    assert wire.routes == [[b"GET", route.encode()]]
