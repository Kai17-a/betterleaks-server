"""Limits of PiiAnalyzer: the number of waiting analyses, the deadline, and
the cost of the result filter. A stub engine stands in for the model."""

import threading
import time
from types import SimpleNamespace

import pytest

from pii_service.chunking import CHUNK_CHARS
from pii_service.engine import (
    Busy,
    DeadlineExceeded,
    PiiAnalyzer,
    Result,
    _drop_phone_lookalikes,
)


class StubEngine:
    def __init__(self, delay=0.0):
        self.delay = delay
        self.calls = 0
        self.started = threading.Event()
        self.release = threading.Event()
        self.release.set()
        self.registry = SimpleNamespace(get_recognizers=lambda *a, **k: [])
        self.nlp_engine = SimpleNamespace(process_text=lambda text, language: None)

    def analyze(self, text, **kwargs):
        self.calls += 1
        self.started.set()
        assert self.release.wait(5)
        time.sleep(self.delay)
        return []


def run(fn):
    out = {}

    def target():
        try:
            out["value"] = fn()
        except Exception as e:  # noqa: BLE001 - the test inspects it
            out["error"] = e

    t = threading.Thread(target=target)
    t.start()
    return t, out


def wait_until(cond):
    end = time.monotonic() + 5
    while not cond():
        assert time.monotonic() < end
        time.sleep(0.01)


def test_too_many_waiting_is_busy():
    engine = StubEngine()
    engine.release.clear()
    analyzer = PiiAnalyzer(engine, max_waiting=1)
    running, _ = run(lambda: analyzer.analyze("a"))
    assert engine.started.wait(5)
    waiting, waited = run(lambda: analyzer.analyze("b"))
    wait_until(lambda: analyzer.waiting == 1)

    with pytest.raises(Busy):
        analyzer.analyze("c")

    engine.release.set()
    running.join()
    waiting.join()
    assert waited == {"value": []}
    # The places are given back.
    assert analyzer.analyze("d") == []


def test_deadline_while_waiting():
    engine = StubEngine()
    engine.release.clear()
    analyzer = PiiAnalyzer(engine)
    running, _ = run(lambda: analyzer.analyze("a"))
    assert engine.started.wait(5)

    with pytest.raises(DeadlineExceeded):
        analyzer.analyze("b", deadline=time.monotonic() + 0.05)
    assert engine.calls == 1

    engine.release.set()
    running.join()


def test_deadline_between_chunks():
    engine = StubEngine(delay=0.1)
    analyzer = PiiAnalyzer(engine)
    text = "あ" * (CHUNK_CHARS * 3)

    with pytest.raises(DeadlineExceeded):
        analyzer.analyze(text, deadline=time.monotonic() + 0.05)
    assert engine.calls == 1
    # The lock is free again.
    assert analyzer.analyze("a") == []


def test_deadline_during_last_chunk():
    engine = StubEngine(delay=0.1)
    with pytest.raises(DeadlineExceeded):
        PiiAnalyzer(engine).analyze("a", deadline=time.monotonic() + 0.05)
    assert engine.calls == 1


def test_past_deadline_runs_nothing():
    engine = StubEngine()
    with pytest.raises(DeadlineExceeded):
        PiiAnalyzer(engine).analyze("a", deadline=time.monotonic() - 1)
    assert engine.calls == 0


def test_drop_phone_lookalikes():
    results = {
        Result("PHONE_NUMBER", 0, 11, 0.4),
        Result("JP_RESIDENT_CODE", 0, 11, 0.65),
        Result("PHONE_NUMBER", 20, 31, 0.4),
        Result("JP_PENSION_NUMBER", 30, 41, 0.65),
        Result("PHONE_NUMBER", 50, 61, 0.4),
        Result("JP_MY_NUMBER", 70, 82, 0.6),
        Result("PHONE_NUMBER", 82, 90, 0.4),
        Result("EMAIL_ADDRESS", 0, 11, 0.5),
    }
    kept = {(r.entity_type, r.start) for r in _drop_phone_lookalikes(results)}
    assert kept == {
        ("JP_RESIDENT_CODE", 0),
        ("JP_PENSION_NUMBER", 30),
        ("PHONE_NUMBER", 50),
        ("JP_MY_NUMBER", 70),
        ("PHONE_NUMBER", 82),
        ("EMAIL_ADDRESS", 0),
    }


def test_drop_phone_lookalikes_is_not_quadratic():
    n = 50_000
    results = [Result("PHONE_NUMBER", i * 40, i * 40 + 11, 0.4) for i in range(n)]
    results += [Result("JP_PENSION_NUMBER", i * 40 + 20, i * 40 + 31, 0.65) for i in range(n)]
    start = time.monotonic()
    kept = _drop_phone_lookalikes(results)
    assert time.monotonic() - start < 2
    assert len(kept) == 2 * n
