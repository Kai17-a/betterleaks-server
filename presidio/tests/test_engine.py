import pytest

from pii_service.engine import JapaneseAddressRecognizer, MyNumberRecognizer, PiiAnalyzer, build_analyzer, chunks


@pytest.fixture(scope="session")
def analyzer():
    return PiiAnalyzer(build_analyzer())


def found(analyzer, text, threshold=0.4):
    return {(r.entity_type, text[r.start : r.end]) for r in analyzer.analyze(text, score_threshold=threshold)}


def test_japanese_sentence(analyzer):
    text = "山田太郎です。電話は090-1234-5678、メールはtaro@example.com、住所は東京都千代田区丸の内1-1-1。"
    got = found(analyzer, text)
    assert ("PERSON", "山田太郎") in got
    assert ("PHONE_NUMBER", "090-1234-5678") in got
    # The address must not swallow the preceding kana.
    assert ("EMAIL_ADDRESS", "taro@example.com") in got
    assert any(t == "LOCATION" and "千代田区" in v for t, v in got)


def test_values_flush_against_kanji(analyzer):
    got = found(analyzer, "カード番号は4111111111111111です。IPは192.168.10.20です。")
    assert ("CREDIT_CARD", "4111111111111111") in got
    assert ("IP_ADDRESS", "192.168.10.20") in got


def test_ascii_tokens_are_not_names(analyzer):
    token = "ghp_" + "x9Kd2LmQ7vRt4Yp8" + "Zs1Wn6Bc3Hf5Jg0Aa2Ee"
    got = found(analyzer, f"GitHubトークンは{token}です。")
    assert not any(v == token for _, v in got)


def test_my_number_needs_context(analyzer):
    valid = "123456789018"
    assert MyNumberRecognizer.check_digit_ok(valid)
    assert not MyNumberRecognizer.check_digit_ok("123456789012")
    assert ("JP_MY_NUMBER", valid) in found(analyzer, f"マイナンバーは{valid}です。")
    assert not any(t == "JP_MY_NUMBER" for t, _ in found(analyzer, f"注文番号{valid}"))


def test_postal_code(analyzer):
    assert ("POSTAL_CODE", "〒100-0005") in found(analyzer, "〒100-0005 東京都千代田区")
    # The tokenizer splits 郵便番号 into 郵便 and 番号.
    assert ("POSTAL_CODE", "100-0005") in found(analyzer, "郵便番号は100-0005です")
    assert not any(t == "POSTAL_CODE" for t, _ in found(analyzer, "部品番号は100-0005です"))


def test_my_number_after_kojin_bango(analyzer):
    valid = "123456789018"
    # 個人番号 is split into 個人 and 番号, so it is matched by the pattern.
    assert ("JP_MY_NUMBER", valid) in found(analyzer, f"個人番号: {valid}")


def test_entities_filter(analyzer):
    text = "山田太郎のメールはtaro@example.com"
    got = analyzer.analyze(text, entities=["EMAIL_ADDRESS"], score_threshold=0.4)
    assert {r.entity_type for r in got} == {"EMAIL_ADDRESS"}


def test_long_text_is_chunked(analyzer):
    # Past SudachiPy's 49149-byte input limit, with a value at the very end.
    filler = "これは長い文章です。" * 6000
    text = filler + "メールはtaro@example.com"
    got = analyzer.analyze(text, score_threshold=0.4)
    assert any(r.entity_type == "EMAIL_ADDRESS" and text[r.start : r.end] == "taro@example.com" for r in got)


def test_chunks_cover_text():
    text = "a" * 25 + "\n" + "b" * 40 + "。" + "c" * 30
    parts = list(chunks(text, size=20, overlap=5))
    assert all(len(c) <= 20 for _, c in parts)
    assert all(text[o : o + len(c)] == c for o, c in parts)
    covered = set()
    for o, c in parts:
        covered.update(range(o, o + len(c)))
    assert covered == set(range(len(text)))


def test_hard_cut_overlaps():
    text = "x" * 50
    parts = list(chunks(text, size=20, overlap=5))
    assert [o for o, _ in parts] == [0, 15, 30]


def spans(analyzer, text, entity=None):
    return [
        (r.entity_type, text[r.start : r.end])
        for r in analyzer.analyze(text, score_threshold=0.4)
        if entity is None or r.entity_type == entity
    ]


def test_json_quotes_are_not_names(analyzer):
    text = '{"name": "山田太郎", "phone": "090-1234-5678", "email": "taro@example.com"}'
    got = spans(analyzer, text)
    assert all(any(c.isalnum() for c in v) for _, v in got), got
    assert all(not v.startswith('"') and not v.endswith('"') for _, v in got), got


def test_results_do_not_cross_lines(analyzer):
    text = "日時：2026年12月16日\n参加者：山田太郎、佐藤花子\n決定事項：リリースを来週に延期する"
    got = spans(analyzer, text)
    assert ("PERSON", "佐藤花子") in got
    assert all("\n" not in v for _, v in got), got


def test_unbalanced_brackets_are_trimmed(analyzer):
    got = spans(analyzer, "担当の山田太郎（090-1234-5678）がトークンを無効化しました。")
    assert ("PHONE_NUMBER", "090-1234-5678") in got
    got = spans(analyzer, "経理の鈴木（suzuki@example.co.jp）宛てに送ってください。")
    assert all("（" not in v and "）" not in v for _, v in got), got
    assert ("EMAIL_ADDRESS", "suzuki@example.co.jp") in got


def test_balanced_brackets_are_kept(analyzer):
    assert ("PHONE_NUMBER", "(03) 1234-5678") in spans(analyzer, "代表 (03) 1234-5678")


def test_split_address_is_joined(analyzer):
    text = "神奈川県横浜市中区山下町1-2-3"
    covered = set()
    for r in analyzer.analyze(text, score_threshold=0.4):
        if r.entity_type == "LOCATION":
            covered.update(range(r.start, r.end))
    assert covered >= set(range(len("神奈川県横浜市中区"))), spans(analyzer, text)


def test_names_without_separators(analyzer):
    # The model finds 山田太郎, 佐藤 and 高橋健一 but not 花子.
    text = "参加者山田太郎佐藤花子高橋健一"
    covered = set()
    for r in analyzer.analyze(text, score_threshold=0.4):
        if r.entity_type == "PERSON":
            covered.update(range(r.start, r.end))
    assert covered >= set(range(text.index("山田"), len(text))), spans(analyzer, text)


ADDRESSES = [
    ("山田太郎090-1234-5678taro@example.com東京都千代田区丸の内1-1-1", "東京都千代田区丸の内1-1-1"),
    ("ip192.168.0.1東京都渋谷区道玄坂1-2-3", "東京都渋谷区道玄坂1-2-3"),
    ("TEL0312345678住所東京都港区六本木6-10-1", "東京都港区六本木6-10-1"),
    ("〒530-0001大阪府大阪市北区梅田1丁目1番1号", "大阪府大阪市北区梅田1丁目1番1号"),
    ("送付先は北海道札幌市中央区北1条西2丁目1番地です", "北海道札幌市中央区北1条西2丁目1番地"),
    ("京都府京都市左京区吉田本町36-1", "京都府京都市左京区吉田本町36-1"),
    ('{"address":"東京都新宿区西新宿2-8-1","tel":"03-1234-5678"}', "東京都新宿区西新宿2-8-1"),
    ("お届け先：沖縄県那覇市泉崎１－２－２　山田太郎様", "沖縄県那覇市泉崎１－２－２"),
    ("東京都千代田区丸の内一丁目一番一号", "東京都千代田区丸の内一丁目一番一号"),
]


@pytest.mark.parametrize("text,address", ADDRESSES)
def test_addresses_are_covered(analyzer, text, address):
    i = text.index(address)
    covered = set()
    for r in analyzer.analyze(text, score_threshold=0.4):
        covered.update(range(r.start, r.end))
    assert covered >= set(range(i, i + len(address))), spans(analyzer, text)


@pytest.mark.parametrize(
    "text",
    [
        "北海道に旅行に行きました3日間",
        "東京都庁で2時に集合",
        "静岡県産のお茶を100g買いました",
        "大阪府警は2日に発表した",
        "神奈川県横浜市で開催される第3回大会",
        "愛知県名古屋市の会社に2年勤めた",
        # 一 ends a name here, not a block number.
        "北海道札幌市出身の高橋健一と申します",
    ],
)
def test_address_pattern_needs_a_full_address(text):
    assert JapaneseAddressRecognizer().analyze(text, ["LOCATION"]) == []


def test_ip_after_ascii_letters(analyzer):
    assert ("IP_ADDRESS", "192.168.10.20") in spans(analyzer, "ip192.168.10.20に接続")
    assert not any(t == "IP_ADDRESS" for t, _ in spans(analyzer, "v1.2.3.4にアップデート"))
