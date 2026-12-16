"""Presidio analyzer set up for Japanese text.

Presidio's predefined pattern recognizers are registered for English only, and
their regexes rely on \\b and \\w. In Japanese no space separates a value from
the kana or kanji around it, and Python's Unicode \\w treats kana and kanji as
word characters, so "メールはtaro@example.com" has no word boundary before the
address and the email pattern swallows the preceding words. Compiling every
pattern with the ASCII flag restores the boundaries: only ASCII letters,
digits and "_" count as word characters. Presidio matches with the third-party
regex module, whose flag values differ from those of re.
"""

from __future__ import annotations

import bisect
import re
import threading
import time

import regex
from dataclasses import dataclass

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerRegistry, RecognizerResult
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_analyzer.predefined_recognizers import (
    CreditCardRecognizer,
    CryptoRecognizer,
    EmailRecognizer,
    IbanRecognizer,
    IpRecognizer,
    PhoneRecognizer,
    SpacyRecognizer,
    UrlRecognizer,
)

LANGUAGE = "ja"
MODEL = "ja_core_news_lg"

# Flags for every pattern recognizer: Presidio's defaults plus ASCII.
ASCII_REGEX_FLAGS = regex.DOTALL | regex.MULTILINE | regex.IGNORECASE | regex.ASCII

# ja_core_news NER labels mapped to Presidio entities. Labels left out
# (CARDINAL, MONEY, PRODUCT, ...) are not personal data.
NER_ENTITY_MAPPING = {
    "PERSON": "PERSON",
    "PET_NAME": "PERSON",
    "GPE": "LOCATION",
    "LOC": "LOCATION",
    "FAC": "LOCATION",
    "ORG": "ORGANIZATION",
    "NORP": "NRP",
    "DATE": "DATE_TIME",
    "TIME": "DATE_TIME",
    "PHONE": "PHONE_NUMBER",
}
NER_ENTITIES = sorted(set(NER_ENTITY_MAPPING.values()))
# TITLE_AFFIX is kept out of NER_ENTITY_MAPPING but not ignored, so that
# JapaneseNerRecognizer can see it (see GIVEN_NAME).
NER_LABELS_IGNORED = [
    "CARDINAL", "EVENT", "LANGUAGE", "LAW", "MONEY", "MOVEMENT", "ORDINAL",
    "PERCENT", "PRODUCT", "QUANTITY", "WORK_OF_ART",
]

# The NER model reads ASCII tokens such as API keys, hashes and identifiers as
# names. A single ASCII word with a digit or a symbol is such a token rather
# than personal data; credentials are betterleaks' job.
ASCII_NOISE = re.compile(r"(?=.*[0-9_=+/@])[\x21-\x7e]+")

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

# Context words are matched as substrings of single tokens, and the Japanese
# tokenizer splits compounds: 郵便番号 becomes 郵便 and 番号. So each word here
# must fit in one token; 番号 alone would also match 注文番号 and the like.
JP_PHONE_CONTEXT = ["電話", "携帯", "TEL", "phone", "連絡先", "FAX"]
MY_NUMBER_CONTEXT = ["マイナンバー"]
POSTAL_CODE_CONTEXT = ["郵便", "〒", "住所"]


class MyNumberRecognizer(PatternRecognizer):
    """Japan's individual number (マイナンバー): 12 digits with a check digit.

    A bare run of 12 digits is common, so the base score stays under the
    usual threshold and a context word such as マイナンバー is needed.
    """

    PATTERNS = [
        Pattern("my number", r"(?<!\d)\d{4}[- ]?\d{4}[- ]?\d{4}(?!\d)", 0.3),
        # 個人番号 is two tokens, so it cannot be a context word; the regex
        # module's variable-length lookbehind finds it instead.
        Pattern("my number after 個人番号", r"(?<=個人番号\D{0,10})\d{4}[- ]?\d{4}[- ]?\d{4}(?!\d)", 0.65),
    ]

    def __init__(self, supported_language: str = LANGUAGE):
        super().__init__(
            supported_entity="JP_MY_NUMBER",
            patterns=self.PATTERNS,
            context=MY_NUMBER_CONTEXT,
            supported_language=supported_language,
            global_regex_flags=ASCII_REGEX_FLAGS,
        )

    def invalidate_result(self, pattern_text: str) -> bool:
        # invalidate_result, not validate_result: a valid check digit must not
        # lift the score, since one in eleven random numbers has one.
        return not self.check_digit_ok(pattern_text)

    @staticmethod
    def check_digit_ok(pattern_text: str) -> bool:
        digits = [int(c) for c in pattern_text if c.isdigit()]
        if len(digits) != 12:
            return False
        # Check digit per the 行政手続における特定の個人を識別するための番号の
        # 利用等に関する法律施行令 article 8: weights 2..7 from the right.
        body = digits[:11]
        total = 0
        for n, d in enumerate(reversed(body), start=1):
            total += d * (n + 1 if n <= 6 else n - 5)
        remainder = total % 11
        check = 0 if remainder <= 1 else 11 - remainder
        return check == digits[11]


class JapanesePostalCodeRecognizer(PatternRecognizer):
    """Japanese postal codes. With the 〒 mark the code is certain; a bare
    NNN-NNNN needs a context word."""

    PATTERNS = [
        Pattern("postal code with mark", r"〒\s?\d{3}-?\d{4}(?!\d)", 0.7),
        Pattern("postal code", r"(?<![\d-])\d{3}-\d{4}(?![\d-])", 0.2),
    ]

    def __init__(self, supported_language: str = LANGUAGE):
        super().__init__(
            supported_entity="POSTAL_CODE",
            patterns=self.PATTERNS,
            context=POSTAL_CODE_CONTEXT,
            supported_language=supported_language,
            global_regex_flags=ASCII_REGEX_FLAGS,
        )


# Japanese public numbers other than My Number. Bare, most are runs of digits
# like any order or part number, so each pattern needs a word naming the
# number shortly before it, found with the regex module's variable-length
# lookbehind (context words cannot be used: see JP_PHONE_CONTEXT). The gap
# may not hold a digit or a line break.
_GAP = r"[^0-9０-９\n]{0,15}"
_ALNUM_GAP = r"[^0-9０-９A-Za-z\n]{0,15}"


def _after(words, value, gap=_GAP):
    return rf"(?<=(?:{words}){gap}){value}"


_D = r"(?<![0-9])"  # not after a digit
_END = r"(?![0-9])"  # not before a digit

JP_PUBLIC_NUMBERS = {
    # entity: patterns
    "JP_DRIVER_LICENSE": [
        Pattern("driver license", _after("免許", rf"{_D}[0-9]{{4}}[- ]?[0-9]{{4}}[- ]?[0-9]{{4}}{_END}"), 0.65),
    ],
    "JP_PASSPORT": [
        Pattern("passport", _after("旅券|パスポート", r"\b[A-Z]{2}[0-9]{7}\b", _ALNUM_GAP), 0.65),
    ],
    "JP_PENSION_NUMBER": [
        Pattern("basic pension number", _after("年金", rf"{_D}[0-9]{{4}}-?[0-9]{{6}}{_END}(?!-[0-9])"), 0.65),
    ],
    # Two letters, eight digits and two letters is distinctive enough alone.
    "JP_RESIDENCE_CARD": [
        Pattern("residence card", r"\b[A-Z]{2}[0-9]{8}[A-Z]{2}\b", 0.6),
    ],
    "JP_RESIDENT_CODE": [
        Pattern("resident code", _after("住民票", rf"{_D}[0-9]{{11}}{_END}"), 0.65),
    ],
    "JP_EMPLOYMENT_INSURANCE": [
        Pattern("employment insurance", _after("雇用保険", rf"{_D}[0-9]{{4}}-?[0-9]{{6}}-?[0-9]{_END}"), 0.65),
    ],
    # The insurer number has 6 or 8 digits; the 記号 and 番号 of the insured
    # vary by insurer and follow a mention of the card.
    "JP_HEALTH_INSURANCE": [
        Pattern("insurer number", _after("保険者番号", rf"{_D}(?:[0-9]{{8}}|[0-9]{{6}}){_END}"), 0.65),
        Pattern(
            "insured symbol and number",
            rf"(?<=保険証[^\n]{{0,30}}(?:記号|番号)[^0-9０-９\n]{{0,5}}){_D}[0-9０-９]{{1,10}}(?![0-9０-９-])",
            0.65,
        ),
    ],
    # Seven digits after 口座 or an account type; ゆうちょ has a 5-digit
    # symbol and an up to 8-digit number.
    "JP_BANK_ACCOUNT": [
        Pattern("bank account", _after("口座|普通|当座|貯蓄", rf"{_D}[0-9]{{7}}{_END}"), 0.65),
        Pattern("japan post symbol", r"(?<=ゆうちょ[^\n]{0,20}記号[^0-9\n]{0,5})(?<![0-9])[0-9]{5}(?![0-9])", 0.65),
        Pattern("japan post number", r"(?<=ゆうちょ[^\n]{0,30}番号[^0-9\n]{0,5})(?<![0-9])[0-9]{1,8}(?![0-9])", 0.65),
    ],
}


def _public_number_recognizers():
    return [
        PatternRecognizer(
            supported_entity=entity,
            name=f"{entity.title().replace('_', '')}Recognizer",
            patterns=patterns,
            supported_language=LANGUAGE,
            global_regex_flags=ASCII_REGEX_FLAGS,
        )
        for entity, patterns in JP_PUBLIC_NUMBERS.items()
    ]


# NER spans can run over quotes, brackets, punctuation and line breaks
# ('"山田', '佐藤花子\n決定事項', '鈴木（suzuki@...'). No name, place or
# organization contains these, so a span is cut into pieces at them.
NER_DELIMITERS = re.compile(r"[\n\r\"'`“”‘’()（）\[\]［］{}｛｝<>＜＞「」『』【】〈〉《》、。，．,;；：！？!?]+")

# Entities that must hold a letter (kana, kanji or Latin); other pieces are
# leftovers such as "00" from a time.
NER_NAMED_ENTITIES = {"PERSON", "LOCATION", "ORGANIZATION", "NRP"}

# The NER model sometimes cuts a name in two or misses one between two others
# when nothing separates them (神奈川県横浜市 / 中 / 区山下町, 佐藤 / 花子 /
# 高橋健一). Same-type results this close are joined; at worst a short word
# between two names (と, や) is masked with them.
NER_MAX_JOIN_GAP = 2


def _ner_pieces(text, result):
    start = result.start
    for m in [*NER_DELIMITERS.finditer(text, result.start, result.end), None]:
        end = m.start() if m else result.end
        piece = text[start:end]
        lead = len(piece) - len(piece.lstrip())
        piece = piece.strip()
        has_char = (
            any(c.isalpha() for c in piece)
            if result.entity_type in NER_NAMED_ENTITIES
            else any(c.isalnum() for c in piece)
        )
        if piece and has_char and not ASCII_NOISE.fullmatch(piece):
            yield RecognizerResult(
                result.entity_type,
                start + lead,
                start + lead + len(piece),
                result.score,
                analysis_explanation=result.analysis_explanation,
                recognition_metadata=result.recognition_metadata,
            )
        if m:
            start = m.end()


def _join_close(text, results):
    out = []
    for r in sorted(results, key=lambda r: (r.entity_type, r.start)):
        prev = out[-1] if out else None
        if (
            prev is not None
            and prev.entity_type == r.entity_type
            and 0 <= r.start - prev.end <= NER_MAX_JOIN_GAP
            and not NER_DELIMITERS.search(text, prev.end, r.start)
            and not text[prev.end : r.start].isspace()
        ):
            prev.end = max(prev.end, r.end)
            prev.score = max(prev.score, r.score)
            continue
        out.append(r)
    return out


PREFECTURES = (
    "北海道|青森県|岩手県|宮城県|秋田県|山形県|福島県|茨城県|栃木県|群馬県|埼玉県|千葉県|東京都|神奈川県|"
    "新潟県|富山県|石川県|福井県|山梨県|長野県|岐阜県|静岡県|愛知県|三重県|滋賀県|京都府|大阪府|兵庫県|"
    "奈良県|和歌山県|鳥取県|島根県|岡山県|広島県|山口県|徳島県|香川県|愛媛県|高知県|福岡県|佐賀県|長崎県|"
    "熊本県|大分県|宮崎県|鹿児島県|沖縄県"
)
_ADDRESS_CHAR = r"[一-龥々〆ヵヶァ-ヴーの]"
_BLOCK_UNIT = r"(?:丁目|番地|番|号|条[東西南北]?)"
# A block number: digits with an optional unit, or kanji numerals with a unit.
# Kanji numerals need the unit because names end in them too (高橋健一).
_ADDRESS_BLOCK = rf"(?:[0-9０-９]+{_BLOCK_UNIT}?|[一二三四五六七八九十]+{_BLOCK_UNIT})"


# A building and a room or floor after the block number
# (渋谷マンション301号室, サンプルビル10階).
_ADDRESS_BUILDING = r"(?:[ 　]?[一-龥々ァ-ヴーA-Za-zＡ-Ｚａ-ｚ0-9０-９]{1,20}?[0-9０-９]+(?:号室|階|F|Ｆ))"


class JapaneseAddressRecognizer(PatternRecognizer):
    """Japanese street addresses: a prefecture, one or more 市区町村郡 units,
    a town name, a block number and optionally a building and room
    (東京都千代田区丸の内1-1-1, 北海道札幌市中央区北1条西2丁目1番地,
    京都府京都市下京区烏丸通七条下ル東塩小路町721-1).

    The NER model misses addresses that are run together with other values
    ("...taro@example.com東京都千代田区丸の内1-1-1") or cuts them short; this
    does not depend on it. A prefecture or city alone (東京都, 神奈川県横浜市)
    is left to the NER model.
    """

    PATTERNS = [
        Pattern(
            "jp address",
            rf"(?:{PREFECTURES})"
            rf"(?:{_ADDRESS_CHAR}{{1,8}}?(?:市|区|町|村|郡))+"
            # Greedy, so that Kyoto's street directions (烏丸通七条下ル) are
            # taken whole instead of ending at a kanji numeral and a unit.
            rf"{_ADDRESS_CHAR}{{0,20}}"
            rf"{_ADDRESS_BLOCK}(?:[-－‐ーの]?{_ADDRESS_BLOCK})*"
            rf"{_ADDRESS_BUILDING}?",
            0.6,
        )
    ]

    def __init__(self, supported_language: str = LANGUAGE):
        super().__init__(
            supported_entity="LOCATION",
            patterns=self.PATTERNS,
            supported_language=supported_language,
            global_regex_flags=ASCII_REGEX_FLAGS,
        )


_ORG_NAME_CHAR = r"[一-龥々ァ-ヴーA-Za-zＡ-Ｚａ-ｚ0-9０-９・&＆]"
_LEGAL_FORMS = (
    "株式会社|有限会社|合同会社|合資会社|合名会社|一般社団法人|一般財団法人|公益社団法人|公益財団法人|"
    "医療法人社団|医療法人財団|医療法人|学校法人|社会福祉法人|特定非営利活動法人|NPO法人"
)


class JapaneseOrganizationRecognizer(PatternRecognizer):
    """Organizations named with a legal form (株式会社サンプル商事, サンプル技研
    株式会社, 合同会社テスト企画) and clinics (サンプルクリニック), which the NER
    model often misses. Names with hiragana are left to it."""

    PATTERNS = [
        Pattern("legal form first", rf"(?:{_LEGAL_FORMS}){_ORG_NAME_CHAR}{{1,20}}", 0.6),
        Pattern("legal form last", rf"{_ORG_NAME_CHAR}{{1,20}}?(?:株式会社|有限会社|合同会社)", 0.6),
        Pattern("clinic", r"[一-龥々ァ-ヴーA-Za-z]{2,15}?クリニック", 0.6),
    ]

    def __init__(self, supported_language: str = LANGUAGE):
        super().__init__(
            supported_entity="ORGANIZATION",
            patterns=self.PATTERNS,
            supported_language=supported_language,
            global_regex_flags=ASCII_REGEX_FLAGS,
        )


# The NER model sometimes tags a given name as a title after the surname
# (加藤 / 美咲). Real titles hold one of these characters (様, 部長, 院長,
# 先生, 社員, ...), so a short kanji "title" without one is taken as part of
# the name.
GIVEN_NAME = re.compile(r"(?!.*[様殿氏君長員役師士官主生監補佐席任事頭将帥公卿先輩])[一-龥々]{1,3}")

# Before the NER model runs, values found by the pattern recognizers are
# blanked with this character. Next to emails and phone numbers the model
# reads whole lines as one product name and misses the names in them
# (1. 森田翔太 morita@example.com 090-...), or runs names into the values.
BLANK = "\u3000"


class JapaneseNerRecognizer(SpacyRecognizer):
    """spaCy NER with its spans cut at punctuation and at blanked values,
    ASCII tokens dropped (see ASCII_NOISE), given names read as titles added
    and split names joined."""

    def analyze(self, text, entities, nlp_artifacts=None):
        results = super().analyze(text, entities, nlp_artifacts)
        cut_text = text
        if nlp_artifacts is not None and nlp_artifacts.tokens is not None:
            blanked = nlp_artifacts.tokens.text
            if len(blanked) == len(text):
                # A blanked value ends a name, like a line break.
                cut_text = "".join("\n" if b == BLANK and c != BLANK else c for c, b in zip(text, blanked))
            titles = {e.start_char: e.end_char for e in nlp_artifacts.entities if e.label_ == "TITLE_AFFIX"}
            for r in results:
                end = titles.get(r.end)
                if r.entity_type == "PERSON" and end and GIVEN_NAME.fullmatch(text[r.end : end]):
                    r.end = end
        pieces = [p for r in results for p in _ner_pieces(cut_text, r)]
        return _join_close(text, pieces)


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


# IPv4 bounded by digits and dots only, so that it is found after ASCII letters
# too ("ip192.168.10.20"), where the stock pattern's \b fails. A leading v is
# excluded for version numbers (v1.2.3.4).
_IPV4_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
IPV4_GLUED = Pattern(
    "IPv4 next to letters",
    rf"(?<![0-9.vV]){_IPV4_OCTET}(?:\.{_IPV4_OCTET}){{3}}(?![0-9])(?!\.[0-9])",
    0.6,
)


def _pattern_recognizers():
    recognizers = [
        EmailRecognizer(supported_language=LANGUAGE),
        IpRecognizer(supported_language=LANGUAGE, patterns=[*IpRecognizer.PATTERNS, IPV4_GLUED]),
        UrlRecognizer(supported_language=LANGUAGE),
        CreditCardRecognizer(supported_language=LANGUAGE),
        CryptoRecognizer(supported_language=LANGUAGE),
        MyNumberRecognizer(),
        JapanesePostalCodeRecognizer(),
        JapaneseAddressRecognizer(),
        JapaneseOrganizationRecognizer(),
        *_public_number_recognizers(),
    ]
    for r in recognizers:
        r.global_regex_flags = ASCII_REGEX_FLAGS
    return recognizers


def build_analyzer() -> AnalyzerEngine:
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
    for r in _pattern_recognizers():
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
    return AnalyzerEngine(
        nlp_engine=nlp_engine, registry=registry, supported_languages=[LANGUAGE]
    )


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
            for r in self._analyzer.analyze(
                text=chunk,
                language=LANGUAGE,
                entities=entities,
                score_threshold=score_threshold,
                nlp_artifacts=self._nlp_artifacts(chunk),
            ):
                start, end = trim_span(chunk, r.start, r.end)
                if start < end and start >= context:
                    found.add(Result(r.entity_type, offset + start, offset + end, round(r.score, 4)))
        # The last chunk can run past the deadline too.
        _remaining(deadline)
        return sorted(_drop_phone_lookalikes(found), key=lambda r: (r.start, -r.end, r.entity_type))

    def _nlp_artifacts(self, text):
        """Runs the NLP pipeline on text with pattern values blanked (see
        BLANK). Offsets stay the same since each character is replaced by one.
        All recognizers run here regardless of the requested entities, so that
        the NER results do not depend on them."""
        blanked = list(text)
        for rec in self._analyzer.registry.get_recognizers(LANGUAGE, all_fields=True):
            if isinstance(rec, SpacyRecognizer):
                continue
            for r in rec.analyze(text, rec.supported_entities, None) or []:
                if r.score >= BLANK_MIN_SCORE:
                    blanked[r.start : r.end] = BLANK * (r.end - r.start)
        return self._analyzer.nlp_engine.process_text("".join(blanked), LANGUAGE)
