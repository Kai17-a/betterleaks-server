"""The PII analyzer: Presidio with the recognizers of .recognizers, run one
analysis at a time over chunks of the text."""

from __future__ import annotations

import bisect
import threading
import time
from dataclasses import dataclass

from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_analyzer.predefined_recognizers import IbanRecognizer, PhoneRecognizer, SpacyRecognizer

from .chunking import chunks
from .custom import CustomRecognizer, add_custom_recognizers
from .recognizers import (
    BLANK,
    JP_PHONE_CONTEXT,
    JP_PUBLIC_NUMBERS,
    LANGUAGE,
    MODEL,
    NER_ENTITIES,
    NER_ENTITY_MAPPING,
    NER_LABELS_IGNORED,
    JapaneseNerRecognizer,
    pattern_recognizers,
)


def build_analyzer(custom_recognizers=()) -> AnalyzerEngine:
    """custom_recognizers (see .custom) are added next to the built-in ones.
    Raises custom.ConfigError when one reports a built-in entity type."""
    provider = NlpEngineProvider(
        nlp_configuration={
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": LANGUAGE, "model_name": MODEL}],
            "ner_model_configuration": {
                "model_to_presidio_entity_mapping": NER_ENTITY_MAPPING,
                "labels_to_ignore": NER_LABELS_IGNORED,
            },
        }
    )
    nlp_engine = provider.create_engine()

    registry = RecognizerRegistry(supported_languages=[LANGUAGE])
    for r in pattern_recognizers():
        registry.add_recognizer(r)
    registry.add_recognizer(
        PhoneRecognizer(
            supported_language=LANGUAGE,
            context=JP_PHONE_CONTEXT,
            supported_regions=("JP", "US", "GB"),
        )
    )
    # IbanRecognizer uses the regex module with its own flags.
    registry.add_recognizer(IbanRecognizer(supported_language=LANGUAGE))
    registry.add_recognizer(
        JapaneseNerRecognizer(supported_language=LANGUAGE, supported_entities=NER_ENTITIES)
    )
    add_custom_recognizers(registry, list(custom_recognizers))
    return AnalyzerEngine(
        nlp_engine=nlp_engine, registry=registry, supported_languages=[LANGUAGE]
    )



# Brackets that may enclose part of a value, e.g. "(03) 1234-5678".
BRACKETS = {"(": ")", "（": "）", "[": "]", "［": "］", "「": "」"}
QUOTES = "\"'`“”‘’"


def trim_span(text, start, end):
    """Trims whitespace, quotes and unmatched brackets off both ends of a
    result: "（090-1234-5678" becomes "090-1234-5678"."""
    closing = set(BRACKETS.values())
    changed = True
    while changed and start < end:
        changed = False
        first, last = text[start], text[end - 1]
        piece = text[start:end]
        if first.isspace() or first in QUOTES:
            start, changed = start + 1, True
        elif last.isspace() or last in QUOTES:
            end, changed = end - 1, True
        elif first in BRACKETS and BRACKETS[first] not in piece[1:]:
            start, changed = start + 1, True
        elif last in closing and not any(o in piece[:-1] for o, c in BRACKETS.items() if c == last):
            end, changed = end - 1, True
    return start, end


@dataclass(frozen=True)
class Result:
    entity_type: str
    start: int
    end: int
    score: float


# Pattern results at or above this score are blanked before NER (see BLANK);
# the weak bare postal code and My Number patterns are not.
BLANK_MIN_SCORE = 0.4


# Public numbers found by their own word; the phone recognizer reads some of
# them (11 digits, 4-6-1 digits) as phone numbers too.
PUBLIC_NUMBER_ENTITIES = {"JP_MY_NUMBER", *JP_PUBLIC_NUMBERS}


def _drop_phone_lookalikes(results):
    """Drops PHONE_NUMBER results that overlap a public number. Linear in the
    number of results after sorting: the public numbers are merged into
    disjoint spans, and each phone result looks up the last span that starts
    before its end."""
    spans = []
    for n in sorted((r for r in results if r.entity_type in PUBLIC_NUMBER_ENTITIES), key=lambda r: r.start):
        if spans and n.start < spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], n.end)
        else:
            spans.append([n.start, n.end])
    starts = [s for s, _ in spans]

    def overlaps(r):
        i = bisect.bisect_left(starts, r.end) - 1
        return i >= 0 and spans[i][1] > r.start

    return [r for r in results if r.entity_type != "PHONE_NUMBER" or not overlaps(r)]


# Analyses that may wait for the one running analysis. More get Busy at once,
# so that callers that gave up cannot pile up work.
DEFAULT_MAX_WAITING = 8


class Busy(Exception):
    """Too many analyses are waiting."""


class DeadlineExceeded(Exception):
    """The caller's deadline passed before the analysis ended."""


def _remaining(deadline):
    """Seconds left before deadline (a time.monotonic value), -1 for none."""
    if deadline is None:
        return -1
    left = deadline - time.monotonic()
    if left <= 0:
        raise DeadlineExceeded
    return left


class PiiAnalyzer:
    """Thread-safe wrapper: one analysis at a time, chunked input. At most
    max_waiting analyses wait for the running one; the deadline is checked
    while waiting and before each chunk."""

    def __init__(self, analyzer: AnalyzerEngine, max_waiting: int = DEFAULT_MAX_WAITING):
        self._analyzer = analyzer
        self._lock = threading.Lock()
        self._admitted = threading.BoundedSemaphore(max_waiting + 1)
        self._count_lock = threading.Lock()
        self._waiting = 0

    @property
    def waiting(self) -> int:
        """The number of analyses waiting for the running one."""
        return self._waiting

    @property
    def supported_entities(self) -> list[str]:
        return sorted(self._analyzer.get_supported_entities(language=LANGUAGE))

    def analyze(self, text: str, entities=None, score_threshold: float = 0.0, deadline=None) -> list[Result]:
        """deadline is a time.monotonic value or None. Raises Busy and
        DeadlineExceeded."""
        _remaining(deadline)
        if not self._admitted.acquire(blocking=False):
            raise Busy
        try:
            with self._count_lock:
                self._waiting += 1
            try:
                locked = self._lock.acquire(timeout=_remaining(deadline))
            finally:
                with self._count_lock:
                    self._waiting -= 1
            if not locked:
                raise DeadlineExceeded
            try:
                return self._analyze(text, entities, score_threshold, deadline)
            finally:
                self._lock.release()
        finally:
            self._admitted.release()

    def _analyze(self, text, entities, score_threshold, deadline):
        found = set()
        for offset, chunk, context in chunks(text):
            if not chunk[context:].strip():
                continue
            _remaining(deadline)
            for r in self._analyze_chunk(chunk, entities, score_threshold, deadline):
                start, end = trim_span(chunk, r.start, r.end)
                if start < end and start >= context:
                    found.add(Result(r.entity_type, offset + start, offset + end, round(r.score, 4)))
        # The last chunk can run past the deadline too.
        _remaining(deadline)
        return sorted(_drop_phone_lookalikes(found), key=lambda r: (r.start, -r.end, r.entity_type))

    def _analyze_chunk(self, chunk, entities, threshold, deadline):
        """Analyzes chunk with pattern values blanked for the NER model (see
        BLANK). A blanked value that is not reported (its entity is not
        requested, its score is under threshold, ...) hides the text under
        it from the NER model and nothing masks it. Only then, the NER
        entities are analyzed again with those values left in, and the
        results over them are added."""
        values = self._pattern_values(chunk, entities)
        # Dropped here too, so that a dropped phone number does not count as
        # reported below.
        results = _drop_phone_lookalikes(self._run(chunk, entities, threshold, values))
        ner = NER_ENTITIES if entities is None else [e for e in NER_ENTITIES if e in entities]
        hidden = _uncovered(values, results)
        if not hidden or not ner:
            return results
        _remaining(deadline)
        hidden_set = set(hidden)
        shown = [v for v in values if v not in hidden_set]
        more = self._run(chunk, ner, threshold, shown)
        return results + [r for r in more if any(r.start < e and s < r.end for s, e in hidden)]

    def _run(self, chunk, entities, threshold, blanks):
        blanked = list(chunk)
        for start, end in blanks:
            blanked[start:end] = BLANK * (end - start)
        return self._analyzer.analyze(
            text=chunk,
            language=LANGUAGE,
            entities=entities,
            score_threshold=threshold,
            nlp_artifacts=self._analyzer.nlp_engine.process_text("".join(blanked), LANGUAGE),
        )

    def _pattern_values(self, text, entities=None):
        """The spans of pattern values to blank before NER (see BLANK).
        Offsets stay the same since each character is replaced by one. The
        built-in recognizers run here regardless of the requested entities,
        so that the NER results do not depend on them; _analyze_chunk makes
        up for the values that end up unreported. A custom recognizer runs
        only when its entity is requested (entities None means all): it is
        not there to help the NER model."""
        spans = set()
        for rec in self._analyzer.registry.get_recognizers(LANGUAGE, all_fields=True):
            if isinstance(rec, SpacyRecognizer):
                continue
            if isinstance(rec, CustomRecognizer) and entities is not None and not set(rec.supported_entities) & set(entities):
                continue
            for r in rec.analyze(text, rec.supported_entities, None) or []:
                if r.score >= BLANK_MIN_SCORE:
                    spans.add((r.start, r.end))
        return sorted(spans)


def _uncovered(spans, results):
    """The spans that the results do not cover in full."""
    merged = []
    for r in sorted(results, key=lambda r: r.start):
        if merged and r.start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], r.end)
        else:
            merged.append([r.start, r.end])
    starts = [m[0] for m in merged]

    def covered(start, end):
        i = bisect.bisect_right(starts, start) - 1
        return i >= 0 and merged[i][1] >= end

    return [(s, e) for s, e in spans if not covered(s, e)]
