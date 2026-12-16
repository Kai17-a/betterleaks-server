from pii_service.chunking import chunks


def check_chunks(text, size, overlap):
    """Each chunk is a slice of text at most size long, and together they
    cover text in order."""
    parts = list(chunks(text, size=size, overlap=overlap))
    pos = 0
    for o, c, context in parts:
        assert len(c) <= size
        assert text[o : o + len(c)] == c
        assert 0 <= context <= overlap
        # After a cut at a line or sentence end, the chunk goes on where the
        # last one ended, after its context; after a hard cut, it overlaps.
        assert o + context == pos if context else o <= pos
        pos = o + len(c)
    assert pos == len(text)
    return parts


def test_chunks_cover_text():
    check_chunks("a" * 25 + "\n" + "b" * 40 + "。" + "c" * 30, 20, 5)


def test_hard_cut_overlaps():
    parts = check_chunks("x" * 50, 20, 5)
    assert [(o, ctx) for o, _, ctx in parts] == [(0, 0), (15, 0), (30, 0)]


def test_cut_at_a_sentence_end_keeps_context():
    # The word before the cut stays in the next chunk as context.
    text = "a" * 12 + "番号は？" + "TK1234567" + "b" * 30
    parts = check_chunks(text, 20, 5)
    o, c, context = parts[1]
    assert context == 5 and c.startswith("a番号は？TK")


def test_cut_near_the_middle_keeps_full_context():
    # The cut is right after the middle of the chunk: the context is still
    # overlap long, not only what lies past the middle.
    text = "a" * 10 + "番号は？" + "TK1234567" + "b" * 30
    parts = check_chunks(text, 26, 5)
    assert text.index("？") == 13
    o, c, context = parts[1]
    assert context == 5 and c.startswith("a番号は？TK")
