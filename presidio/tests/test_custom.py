import pytest
from presidio_analyzer import RecognizerRegistry

from pii_service.custom import ConfigError, add_custom_recognizers, load_custom_recognizers
from pii_service.recognizers import LANGUAGE, pattern_recognizers

EMPLOYEE = """
recognizers:
  - entity: EMPLOYEE_ID
    category: custom
    context: [社員番号]
    patterns:
      - name: employee id
        regex: 'EMP-[0-9]{6}'
        score: 0.8
"""


def write(tmp_path, text):
    path = tmp_path / "pii.yaml"
    path.write_text(text, encoding="utf-8")
    return str(path)


def test_load(tmp_path):
    [rec] = load_custom_recognizers(write(tmp_path, EMPLOYEE))
    assert rec.supported_entities == ["EMPLOYEE_ID"]
    assert rec.context == ["社員番号"]
    [p] = rec.patterns
    assert (p.name, p.regex, p.score) == ("employee id", "EMP-[0-9]{6}", 0.8)
    results = rec.analyze("社員番号はEMP-123456です", ["EMPLOYEE_ID"])
    assert [(r.entity_type, r.start, r.end) for r in results] == [("EMPLOYEE_ID", 5, 15)]


def test_minimal_entry(tmp_path):
    [rec] = load_custom_recognizers(
        write(tmp_path, "recognizers:\n  - entity: STAFF_ID\n    patterns:\n      - regex: 'STAFF-[0-9]{6}'\n        score: 1\n")
    )
    assert rec.patterns[0].score == 1.0
    assert rec.patterns[0].name == "STAFF_ID 1"


@pytest.mark.parametrize(
    "text, message",
    [
        ("recognizers:\n  - entity: PASSWORD\n    patterns: [{regex: 'a', score: 0.5}]\n", "PASSWORD"),
    ]
    +
    [
        ("", "recognizers"),
        ("recognizers: []\n", "recognizers"),
        ("recognizers: {}\n", "recognizers"),
        ("other: 1\nrecognizers: []\n", "other"),
        ("recognizers:\n  - patterns: [{regex: 'a', score: 0.5}]\n", "entity"),
        ("recognizers:\n  - entity: employee_id\n    patterns: [{regex: 'a', score: 0.5}]\n", "entity"),
        ("recognizers:\n  - entity: EMPLOYEE_ID\n    patterns: []\n", "patterns"),
        ("recognizers:\n  - entity: EMPLOYEE_ID\n    patterns: [{regex: '(', score: 0.5}]\n", "regex"),
        ("recognizers:\n  - entity: EMPLOYEE_ID\n    patterns: [{regex: '[0-9]*', score: 0.5}]\n", "empty"),
        ("recognizers:\n  - entity: EMPLOYEE_ID\n    patterns: [{regex: 'a'}]\n", "score"),
        ("recognizers:\n  - entity: EMPLOYEE_ID\n    patterns: [{regex: 'a', score: 0}]\n", "score"),
        ("recognizers:\n  - entity: EMPLOYEE_ID\n    patterns: [{regex: 'a', score: 1.5}]\n", "score"),
        ("recognizers:\n  - entity: EMPLOYEE_ID\n    patterns: [{regex: 'a', score: '0.5'}]\n", "score"),
        ("recognizers:\n  - entity: EMPLOYEE_ID\n    patterns: [{regex: 'a', score: true}]\n", "score"),
        ("recognizers:\n  - entity: EMPLOYEE_ID\n    patterns: [{regex: 'a', score: 0.5, flags: 1}]\n", "flags"),
        ("recognizers:\n  - entity: EMPLOYEE_ID\n    category: All\n    patterns: [{regex: 'a', score: 0.5}]\n", "category"),
        ("recognizers:\n  - entity: EMPLOYEE_ID\n    category: credentials\n    patterns: [{regex: 'a', score: 0.5}]\n", "category"),
        ("recognizers:\n  - entity: EMPLOYEE_ID\n    context: 社員番号\n    patterns: [{regex: 'a', score: 0.5}]\n", "context"),
        (
            "recognizers:\n"
            "  - entity: EMPLOYEE_ID\n    patterns: [{regex: 'a', score: 0.5}]\n"
            "  - entity: EMPLOYEE_ID\n    patterns: [{regex: 'b', score: 0.5}]\n",
            "EMPLOYEE_ID",
        ),
        ("recognizers: [\n", "YAML"),
    ],
)
def test_invalid(tmp_path, text, message):
    path = write(tmp_path, text)
    with pytest.raises(ConfigError) as e:
        load_custom_recognizers(path)
    assert path in str(e.value)
    assert message in str(e.value)


def test_missing_file(tmp_path):
    path = str(tmp_path / "missing.yaml")
    with pytest.raises(ConfigError, match="missing.yaml"):
        load_custom_recognizers(path)


def registry():
    reg = RecognizerRegistry(supported_languages=[LANGUAGE])
    for r in pattern_recognizers():
        reg.add_recognizer(r)
    return reg


def test_add_keeps_builtin(tmp_path):
    reg = registry()
    add_custom_recognizers(reg, load_custom_recognizers(write(tmp_path, EMPLOYEE)))
    entities = set(reg.get_supported_entities([LANGUAGE]))
    assert {"EMPLOYEE_ID", "EMAIL_ADDRESS"} <= entities


def test_add_rejects_builtin_entity(tmp_path):
    custom = load_custom_recognizers(
        write(tmp_path, "recognizers:\n  - entity: EMAIL_ADDRESS\n    patterns: [{regex: 'a@b', score: 0.5}]\n")
    )
    with pytest.raises(ConfigError, match="EMAIL_ADDRESS"):
        add_custom_recognizers(registry(), custom)


@pytest.fixture(scope="module")
def custom_analyzer(tmp_path_factory):
    from pii_service.engine import PiiAnalyzer, build_analyzer

    # STAFF_NAME matches a name the NER model finds as PERSON.
    staff = "  - entity: STAFF_NAME\n    patterns:\n      - regex: '山田太郎'\n        score: 0.9\n"
    # MEMBER_NAME is the same with a score under some thresholds.
    member = "  - entity: MEMBER_NAME\n    patterns:\n      - regex: '佐藤花子'\n        score: 0.5\n"
    path = write(tmp_path_factory.mktemp("custom"), EMPLOYEE + staff + member)
    return PiiAnalyzer(build_analyzer(load_custom_recognizers(path)))


def test_analyze_with_custom(custom_analyzer):
    text = "社員番号はEMP-123456、メールはtaro@example.comです。"
    got = {(r.entity_type, text[r.start : r.end], r.score) for r in custom_analyzer.analyze(text, score_threshold=0.4)}
    # The context word 社員番号 can raise the score above the pattern's.
    assert any(t == "EMPLOYEE_ID" and v == "EMP-123456" and s >= 0.8 for t, v, s in got)
    assert any(t == "EMAIL_ADDRESS" for t, _, _ in got)
    only_email = custom_analyzer.analyze(text, entities=["EMAIL_ADDRESS"], score_threshold=0.4)
    assert [r.entity_type for r in only_email] == ["EMAIL_ADDRESS"]
    assert "EMPLOYEE_ID" in custom_analyzer.supported_entities


# A custom recognizer that is not requested must not hide what the NER model
# finds: its values are blanked before NER only when its entity is requested.
def test_unrequested_custom_does_not_hide_ner(custom_analyzer):
    text = "担当は山田太郎です。"
    names = {(r.entity_type, text[r.start : r.end]) for r in custom_analyzer.analyze(text, entities=["PERSON"], score_threshold=0.4)}
    assert ("PERSON", "山田太郎") in names
    everything = {(r.entity_type, text[r.start : r.end]) for r in custom_analyzer.analyze(text, score_threshold=0.4)}
    assert any(v == "山田太郎" for _, v in everything)


# A custom value under the request's threshold is not reported, so it must not
# hide the name the NER model finds there either.
@pytest.mark.parametrize("entities", [None, ["PERSON", "MEMBER_NAME"]])
def test_custom_under_threshold_does_not_hide_ner(custom_analyzer, entities):
    text = "担当は佐藤花子です。"
    got = custom_analyzer.analyze(text, entities=entities, score_threshold=0.7)
    assert any(r.start <= 3 and r.end >= 7 for r in got), [(r.entity_type, text[r.start : r.end]) for r in got]
