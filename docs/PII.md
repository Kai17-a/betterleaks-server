# 個人情報（PII）の検出

`presidio/` に、Presidio と spaCy の日本語モデル（`ja_core_news_lg`）を使った PII 検出サービスがある。`-pii-url` でこのサービスを指定すると、シークレットは betterleaks、個人情報は Presidio で検出し、両方をマスクした本文を返す。

```sh
docker compose up --build
curl -s -X POST http://127.0.0.1:8080/v1/scan \
  -H 'Content-Type: application/json' \
  -d '{"content":"山田太郎です。電話は090-1234-5678"}'
# => "redacted_content":"[REDACTED:PERSON]です。電話は[REDACTED:PHONE_NUMBER]"
```

`compose.yaml` は PII サービスを外部に出られない内部ネットワークに置き、ポートも公開しない。PII サービスにはアクセス制限がないため、単独で動かす場合も betterleaks-server からしか届かない場所に置く。

検出する個人情報と、カテゴリ名（Kong ai-sanitizer の `anonymize` と同じ名前）:

| カテゴリ | 種別（`entity_type`） | 検出方法 |
| --- | --- | --- |
| `general` | `PERSON`、`LOCATION`、`ORGANIZATION`、`POSTAL_CODE` | 日本語 NER（固有表現抽出）。住所は、都道府県から番地までそろったもの（建物名と部屋番号を含む）をパターンでも検出する。組織名は、`株式会社` などの法人の種類が付いたものや `クリニック` で終わるものをパターンでも検出する。郵便番号は `〒` 付き、または「郵便番号」などの語の近くにあるもの |
| `phone` | `PHONE_NUMBER` | 日本・米国・英国の電話番号 |
| `email` | `EMAIL_ADDRESS` | パターン |
| `creditcard` | `CREDIT_CARD` | パターンとチェックサム |
| `crypto` | `CRYPTO` | ビットコインアドレス |
| `ip` | `IP_ADDRESS` | IPv4 / IPv6 |
| `bank` | `IBAN_CODE`、`JP_BANK_ACCOUNT` | IBAN。銀行口座番号は「口座」「普通」「当座」などの語の後の 7 桁、ゆうちょ銀行は記号と番号 |
| `nationalid` | `JP_MY_NUMBER`、`JP_PENSION_NUMBER`、`JP_RESIDENCE_CARD`、`JP_RESIDENT_CODE`、`JP_EMPLOYMENT_INSURANCE` | マイナンバーは 12 桁とチェックデジットで、「マイナンバー」「個人番号」などの語の近くにあるものだけ。基礎年金番号、住民票コード、雇用保険被保険者番号は「年金」「住民票」「雇用保険」の語の後にあるものだけ。在留カード番号は形式（英字 2・数字 8・英字 2）だけで検出する |
| `driverlicense` | `JP_DRIVER_LICENSE` | 運転免許証番号。「免許」の語の後の 12 桁 |
| `passport` | `JP_PASSPORT` | 旅券番号。「旅券」「パスポート」の語の後の英字 2・数字 7 桁 |
| `medical` | `JP_HEALTH_INSURANCE` | 健康保険証の保険者番号と、「保険証」の後の記号・番号 |
| `date` | `DATE_TIME` | 日本語 NER |
| `nrp` | `NRP` | 日本語 NER（国籍・宗教・政治的な立場） |
| `url`、`domain` | `URL` | パターン |

- `POST /v1/scan` は既定で `date`、`nrp`、`url` 以外をマスクする。リクエストの `pii_categories` で変えられる。
- `-pii-categories` を指定すると、両方のエンドポイントの既定と上限がそのカテゴリになる。`/v1/scan` で範囲外のカテゴリを指定すると 400、JSON-RPC の `anonymize` の範囲外のカテゴリは無視する。`compose.yaml` では `all` を有効にし、ほかのカテゴリを 1 行ずつコメントアウトして書いてある。絞るときは `all` をコメントアウトし、マスクするカテゴリの行を有効にする。
- JSON-RPC（Kong ai-sanitizer）は `params.anonymize` に従う。`credentials` を指定したかどうかにかかわらず、シークレットは常にマスクする。
- PII サービスに接続できない、エラーを返す、制限時間を超えた場合は、本文を返さずにエラーにする（`/v1/scan` は 503、JSON-RPC は `-32000`）。個人情報を対象にしないリクエスト（`pii_categories: []` や `anonymize: ["credentials"]`）は PII サービスを呼ばない。
- 個人情報とシークレットの範囲が重なった場合は 1 つの目印にまとめ、シークレットのルール ID を名前に使う。NER がトークンを人名と誤認することがあるため。
- 日本語の文章を前提にしている。英語の文章での精度は確かめていない。NER は確率的に判定するため、見逃しも誤検出もある。入力と出力の例は [EXAMPLES.md](EXAMPLES.md) にある。

## 処理時間と上限

PII サービスの実測（手元の環境）: 4 KB で約 0.07 秒、100 KB で約 2 秒、1 MB で約 14 秒。メモリは約 0.9〜1 GB、上限いっぱいの悪意ある入力では約 1.3 GB。リクエストを 1 件ずつ処理するため、4 KB のプロンプトでも毎秒約 15 件が上限になる。大きな本文が重なると後のリクエストは待たされ、1 MB の本文を 2 件ずつ送り続けている間は、4 KB のプロンプトの約 9 割が 503 になり、残りも 30 秒近く待たされる。上限いっぱいの悪意ある入力（1 MB 全体がトークン）は `-scan-timeout` 以内に終わらず、503 になる。NER の前に、パターンで見つけた値（メールアドレスや電話番号など）を空白に置き換えて精度を上げている。置き換えた値がマスク対象にならない場合（その種別を選んでいない、スコアが閾値未満など）は、その下の氏名などを見逃さないよう、その区画だけ NER をもう一度実行する。そのため、選んでいない種別の値（`/v1/scan` の既定では URL など）を含む本文は、解析に最大で約 2 倍の時間がかかる。`-scan-timeout`（既定 30 秒）にはこの待ち時間も含まれる。PII サービスは、待っているリクエストが `PII_MAX_WAITING` 件を超えた場合と、届いてから `PII_ANALYZE_TIMEOUT_SECONDS` 以内に解析が終わらない場合に 503 を返し、それ以上は解析しない。呼び出し側が諦めたリクエストの解析が溜まらないようにするため。

## PII サービスの設定

環境変数で設定する。

| 環境変数 | 既定値 | 説明 |
| --- | --- | --- |
| `PII_SERVICE_ADDR` / `PII_SERVICE_PORT` | `0.0.0.0` / `3000` | 待ち受けアドレス |
| `PII_SCORE_THRESHOLD` | `0.4` | スコアがこの値未満の検出を捨てる |
| `PII_SERVICE_MAX_BODY_BYTES` | `16777216` | リクエストボディの上限 |
| `PII_ANALYZE_TIMEOUT_SECONDS` | `30` | リクエストが届いてから解析が終わるまでの制限時間。待ち時間を含む。`-scan-timeout` 以下にする |
| `PII_MAX_WAITING` | `8` | 実行中の解析を待てるリクエストの数。超えたリクエストは 503 |
| `PII_CUSTOM_RECOGNIZERS` | なし | 独自パターンのファイル（YAML）のパス。[独自の個人情報パターン](#独自の個人情報パターン) |

PII サービスは外部と通信しない。Presidio がメールアドレスや URL の判定に使う公開サフィックスリストは、イメージのビルド時に取得して同梱する。

## 独自の個人情報パターン

社員番号のような独自の個人情報は、YAML のファイルに種別、正規表現、スコアを書いて追加できる。同じファイルを PII サービスと betterleaks-server の両方に渡す。PII サービスはパターンを登録し、betterleaks-server は種別とカテゴリの対応を読み込む。組み込みの検出はそのまま使われる。

```yaml
# pii.yaml
recognizers:
  - entity: EMPLOYEE_ID        # 種別（英大文字・数字・_）。組み込みの種別や PASSWORD とは別の名前にする
    category: custom           # 選ぶときのカテゴリ（省略すると custom）
    context: [社員番号]         # 近くにあるとスコアを上げる語（省略可）
    patterns:
      - name: employee id      # 省略可
        regex: 'EMP-[0-9]{6}'  # Python（regex モジュール）の正規表現
        score: 0.8             # 0 より大きく 1 以下
```

- `category` を省略すると `custom` になる。Kong ai-sanitizer の `anonymize` で選べるのは `custom` か既存のカテゴリ名だけなので、Kong から使う場合はそのどちらかにする。`general` など既存のカテゴリ名にすると、そのカテゴリに追加される。新しい名前（例: `employee`）は `pii_categories` と、Kong を通さない JSON-RPC で選べる。
- `all` / `all_and_credentials` には追加した種別も含まれる。`POST /v1/scan` の既定（`pii_categories` なし）には、既定のカテゴリ（`general` など）に追加した場合だけ含まれ、`custom` は含まれない。`-pii-categories` を指定したサーバーでは、その範囲外のカテゴリは選べない（`/v1/scan` は 400、JSON-RPC は無視）。
- 正規表現は組み込みのパターンと同じく大文字小文字を区別せず、`\b` や `\w` は ASCII の英数字だけを単語の文字として扱う。スコアが `PII_SCORE_THRESHOLD`（既定 0.4）未満のパターンは、`context` の語が近くにある場合だけ検出される。
- 独自パターンは、その種別を選んだリクエストでだけ検出に使う。選んでいないリクエストや、スコアが閾値未満のときは、組み込みの検出（氏名の NER など）に影響しない。選んだリクエストで独自パターンと氏名などが重なった場合は、独自パターンの種別でマスクされる。
- 設定は起動時に 1 回だけ読み込む。ファイルが読めない、YAML が不正、正規表現・スコアが不正、種別が組み込みと重なる、種別が `PASSWORD`（シークレットの報告に使う）である、といった場合は、読み込んだサービスがエラーを出して起動を中止する。正規表現の文法は PII サービスだけが確認する。

Docker Compose では、ファイルを両方のサービスに読み取り専用でマウントする。

```yaml
services:
  betterleaks-server:
    # ...
    volumes:
      - ./pii.yaml:/config/pii.yaml:ro
    environment:
      BETTERLEAKS_SERVER_PII_CONFIG: /config/pii.yaml
  pii:
    # ...
    volumes:
      - ./pii.yaml:/config/pii.yaml:ro
    environment:
      PII_CUSTOM_RECOGNIZERS: /config/pii.yaml
```

パターンを変えたときは PII サービスを、種別やカテゴリを追加・変更したときは両方を再起動する。イメージの再ビルドは要らない。PII サービスにない種別を betterleaks-server が要求すると、PII サービスが 400 を返し、スキャンはエラーになる。

```sh
docker compose restart pii betterleaks-server
```

カテゴリの指定例:

```sh
# 社員番号とメールアドレスをマスクする
curl -s -X POST http://127.0.0.1:8080/v1/scan -H 'Content-Type: application/json' \
  -d '{"content":"社員番号はEMP-123456、メールはtaro@example.com","pii_categories":["custom","email"]}'
# => "redacted_content":"社員番号は[REDACTED:EMPLOYEE_ID]、メールは[REDACTED:EMAIL_ADDRESS]"
```

JSON-RPC（Kong ai-sanitizer）では `"anonymize": ["custom", "email"]` のように指定する。ファイルは UID 65532 から読める権限（例: `644`）にしておく。
