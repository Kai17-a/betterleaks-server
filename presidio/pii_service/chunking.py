"""Splitting text into chunks the Japanese tokenizer accepts."""

from __future__ import annotations

# The Japanese tokenizer (SudachiPy) rejects input over 49149 bytes, so text
# is analyzed in chunks of at most this many characters (4 bytes each at most).
CHUNK_CHARS = 10_000
# When a chunk has to be cut inside a line, the next one starts this many
# characters earlier so that a value on the cut is whole in one of them. After
# a cut at a line or sentence end, the next one also starts this many earlier,
# as context only: patterns that need a word before the value (パスポート番号は？
# TK1234567) still see it.
CHUNK_OVERLAP = 200
# Cut points preferred over a hard cut, best first.
LINE_BREAK = "\n"
SENTENCE_ENDS = "。！？!?"


def chunks(text: str, size: int = CHUNK_CHARS, overlap: int = CHUNK_OVERLAP):
    """Yields (offset, chunk, context) triples covering text, each chunk at
    most size long. Results in the first context characters of a chunk are
    the previous chunk's and are dropped.

    A chunk ends after the last line break in its second half if there is
    one, else after the last sentence end, else at size. After such a cut the
    next chunk starts overlap characters earlier as context; after a hard cut
    it starts overlap characters earlier and keeps its results there.
    """
    n = len(text)
    start, context = 0, 0
    while start < n:
        end = start + size
        if end >= n:
            yield start, text[start:], context
            return
        half = start + size // 2
        cut = text.rfind(LINE_BREAK, half, end)
        if cut < 0:
            cut = max(text.rfind(c, half, end) for c in SENTENCE_ENDS)
        yield start, text[start : cut + 1 if cut >= 0 else end], context
        if cut >= 0:
            # Never back to or before this chunk's start, so text advances.
            context = min(overlap, cut - start)
            start = cut + 1 - context
        else:
            start, context = end - overlap, 0
