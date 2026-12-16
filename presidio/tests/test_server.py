import json
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from pii_service.engine import Busy, DeadlineExceeded, Result
from pii_service.server import make_handler


class FakeAnalyzer:
    supported_entities = ["EMAIL_ADDRESS", "PERSON"]

    def __init__(self):
        self.calls = []
        self.deadlines = []
        self.fail = None

    def analyze(self, text, entities=None, score_threshold=0.0, deadline=None):
        self.calls.append((text, entities, score_threshold))
        self.deadlines.append(deadline)
        if self.fail:
            raise self.fail
        return [Result("PERSON", 0, 2, 0.85)]


@pytest.fixture
def server():
    fake = FakeAnalyzer()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(fake, 1024, 0.4, 30))
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", fake
    httpd.shutdown()


def post(url, body):
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    req = urllib.request.Request(url + "/analyze", data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_analyze(server):
    url, fake = server
    status, body = post(url, {"text": "山田です", "language": "ja", "entities": ["PERSON"]})
    assert status == 200
    assert body == [{"entity_type": "PERSON", "start": 0, "end": 2, "score": 0.85}]
    assert fake.calls == [("山田です", ["PERSON"], 0.4)]


@pytest.mark.parametrize(
    "body",
    [
        b"{",
        b"[]",
        {"text": 1},
        {"text": "a", "language": "en"},
        {"text": "a", "entities": ["NOPE"]},
        {"text": "a", "entities": "PERSON"},
        {"text": "a", "score_threshold": 2},
        {"text": "a", "score_threshold": True},
    ],
)
def test_bad_requests(server, body):
    url, fake = server
    status, resp = post(url, body)
    assert status == 400
    assert "error" in resp
    assert fake.calls == []


def test_too_large(server):
    url, _ = server
    status, _ = post(url, {"text": "a" * 2000})
    assert status == 413


def test_failure_does_not_leak_text(server):
    url, fake = server
    fake.fail = RuntimeError("secret-text")
    status, body = post(url, {"text": "secret-text"})
    assert status == 500
    assert "secret-text" not in json.dumps(body)


@pytest.mark.parametrize("error", [Busy(), DeadlineExceeded()])
def test_busy_and_deadline_are_503(server, error):
    url, fake = server
    fake.fail = error
    status, body = post(url, {"text": "a"})
    assert status == 503
    assert "error" in body


def test_analysis_gets_a_deadline(server):
    url, fake = server
    before = time.monotonic()
    post(url, {"text": "a"})
    (deadline,) = fake.deadlines
    assert before + 29 < deadline <= time.monotonic() + 30


def test_health(server):
    url, _ = server
    with urllib.request.urlopen(url + "/health") as resp:
        assert json.loads(resp.read()) == {"status": "ok"}
