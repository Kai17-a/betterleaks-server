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


@pytest.mark.parametrize("cut", [5_000, 5_007, 9_988])
def test_public_number_across_a_chunk_cut(analyzer, cut):
    # The chunk is cut right after ？, which separates the word for the
    # number from the number, anywhere in the second half of the chunk.
    word = "パスポート番号は？"
    head = "あ" * (cut + 1 - len(word)) + word
    text = head + "TK1234567を確認してください" + "あ" * (10_000 - len(head))
    assert max(text.rfind(c, 5_000, 10_000) for c in "。！？!?\n") == cut
    assert ("JP_PASSPORT", "TK1234567") in set(spans(analyzer, text))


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


def covered(analyzer, text, target, threshold=0.4):
    """Whether every character of target in text is inside some result."""
    cov = set()
    for r in analyzer.analyze(text, score_threshold=threshold):
        cov.update(range(r.start, r.end))
    i = text.index(target)
    return set(range(i, i + len(target))) <= cov


def test_names_in_a_numbered_list(analyzer):
    # The NER model read these lines as one product name across the emails
    # and phone numbers.
    text = (
        "勉強会の参加者\n1. 森田翔太 morita@example.com 090-1111-2222\n"
        "2. 石井真理子 ishii@example.org 080-3333-4444\n3. 松本大輔 matsumoto@example.net 070-5555-6666"
    )
    got = found(analyzer, text)
    for name in ["森田翔太", "石井真理子", "松本大輔"]:
        assert ("PERSON", name) in got
    for email in ["morita@example.com", "ishii@example.org", "matsumoto@example.net"]:
        assert ("EMAIL_ADDRESS", email) in got


def test_name_next_to_value_does_not_swallow_it(analyzer):
    text = '{"name": "山田太郎", "phone": "090-1234-5678"}'
    got = found(analyzer, text)
    assert ("PERSON", "山田太郎") in got
    assert ("PHONE_NUMBER", "090-1234-5678") in got


def test_given_name_read_as_a_title(analyzer):
    assert covered(analyzer, "代表社員 加藤美咲", "加藤美咲")


@pytest.mark.parametrize(
    "text,title",
    [("部長の佐藤様にお伝えください", "佐藤様"), ("田中さんと鈴木先生が来ます", "鈴木先生")],
)
def test_real_titles_stay_out_of_names(analyzer, text, title):
    assert not covered(analyzer, text, title)


@pytest.mark.parametrize(
    "text,org",
    [
        ("乙：合同会社テスト企画（代表社員）", "合同会社テスト企画"),
        ("甲：株式会社サンプル商事", "株式会社サンプル商事"),
        ("取引先はサンプル技研株式会社です", "サンプル技研株式会社"),
        ("医療法人社団サンプル会に紹介する", "医療法人社団サンプル会"),
        ("サンプルクリニック 院長 小林誠", "サンプルクリニック"),
    ],
)
def test_organizations_by_legal_form(analyzer, text, org):
    assert ("ORGANIZATION", org) in found(analyzer, text)


@pytest.mark.parametrize("text", ["株式会社という形態について説明します", "クリニックを予約した", "総合病院に行きました"])
def test_legal_form_alone_is_not_an_organization(analyzer, text):
    got = found(analyzer, text)
    assert not any(t == "ORGANIZATION" and v != "株式会社" for t, v in got)
    assert not any(t == "ORGANIZATION" and "クリニック" in v for t, v in got)


@pytest.mark.parametrize(
    "text,address",
    [
        ("会場：京都府京都市下京区烏丸通七条下ル東塩小路町721-1", "京都府京都市下京区烏丸通七条下ル東塩小路町721-1"),
        ("お届け先は東京都渋谷区道玄坂1-2-3 渋谷マンション301号室。", "東京都渋谷区道玄坂1-2-3 渋谷マンション301号室"),
        ("東京都千代田区丸の内1-1-1サンプルビル10階", "東京都千代田区丸の内1-1-1サンプルビル10階"),
    ],
)
def test_long_town_names_and_buildings(analyzer, text, address):
    assert covered(analyzer, text, address)


def test_address_pattern_stops_before_the_next_sentence():
    text = "住所は東京都渋谷区道玄坂1-2-3です。明日の会議室は5階です。"
    results = JapaneseAddressRecognizer().analyze(text, ["LOCATION"])
    assert [text[r.start : r.end] for r in results] == ["東京都渋谷区道玄坂1-2-3"]


JP_IDS = [
    ("運転免許証番号は123456789012です", "JP_DRIVER_LICENSE", "123456789012"),
    ("免許証：第 1234 5678 9012 号", "JP_DRIVER_LICENSE", "1234 5678 9012"),
    ("パスポート番号はTK1234567です", "JP_PASSPORT", "TK1234567"),
    ("旅券番号：tk1234567", "JP_PASSPORT", "tk1234567"),
    ("基礎年金番号は1234-567890です", "JP_PENSION_NUMBER", "1234-567890"),
    ("年金手帳の番号1234567890", "JP_PENSION_NUMBER", "1234567890"),
    ("在留カード番号はAB12345678CDです", "JP_RESIDENCE_CARD", "AB12345678CD"),
    ("番号AB12345678CDを確認", "JP_RESIDENCE_CARD", "AB12345678CD"),
    ("住民票コードは12345678901です", "JP_RESIDENT_CODE", "12345678901"),
    ("雇用保険被保険者番号は1234-567890-1です", "JP_EMPLOYMENT_INSURANCE", "1234-567890-1"),
    ("健康保険証の保険者番号は06123456です", "JP_HEALTH_INSURANCE", "06123456"),
    ("保険証 記号12 番号345", "JP_HEALTH_INSURANCE", "12"),
    ("保険証 記号12 番号345", "JP_HEALTH_INSURANCE", "345"),
    ("口座は三菱UFJ銀行 渋谷支店 普通 1234567です", "JP_BANK_ACCOUNT", "1234567"),
    ("振込先口座番号：7654321", "JP_BANK_ACCOUNT", "7654321"),
    ("ゆうちょ銀行 記号12345 番号12345678", "JP_BANK_ACCOUNT", "12345"),
    ("ゆうちょ銀行 記号12345 番号12345678", "JP_BANK_ACCOUNT", "12345678"),
]


@pytest.mark.parametrize("text,entity,value", JP_IDS)
def test_japanese_public_numbers(analyzer, text, entity, value):
    assert (entity, value) in found(analyzer, text)


def test_japanese_public_numbers_are_not_phone_numbers(analyzer):
    for text in ["住民票コードは12345678901です", "雇用保険被保険者番号は1234-567890-1です"]:
        assert not any(t == "PHONE_NUMBER" for t, _ in found(analyzer, text))


@pytest.mark.parametrize(
    "text",
    [
        "注文番号123456789012",  # 12 digits without 免許
        "型番はTK1234567です",  # passport format without 旅券
        "伝票番号1234-567890",  # pension format without 年金
        "在庫数は1234567個",  # account format without 口座
        "会員番号12345678901",  # resident code format without 住民票
        "年金の受給額は月15万円です",
        "口座を開設しました",
    ],
)
def test_japanese_public_numbers_need_their_word(analyzer, text):
    jp = {"JP_DRIVER_LICENSE", "JP_PASSPORT", "JP_PENSION_NUMBER", "JP_RESIDENT_CODE",
          "JP_EMPLOYMENT_INSURANCE", "JP_HEALTH_INSURANCE", "JP_BANK_ACCOUNT"}
    assert not any(t in jp for t, _ in found(analyzer, text))
