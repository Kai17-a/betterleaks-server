# betterleaks-server

[betterleaks](https://github.com/betterleaks/betterleaks) v1.10.1 を Go パッケージとして組み込んだ、ローカル用のシークレット検出 API サーバー。LLM に送る前のテキストからシークレットを取り除く前段フィルターとして使える。

[Presidio](https://github.com/microsoft/presidio) を使った PII 検出サービス（`presidio/`）を組み合わせると、氏名や電話番号などの個人情報も同時にマスクできる（[個人情報（PII）の検出](#個人情報piiの検出)）。

## 起動

```sh
go run ./cmd/betterleaks-server                       # 127.0.0.1:8080 で待ち受け
go run ./cmd/betterleaks-server -addr 127.0.0.1:9000  # アドレス変更
```

| 設定 | 既定値 | 説明 |
| --- | --- | --- |
| `-addr` / `BETTERLEAKS_SERVER_ADDR` | `127.0.0.1:8080` | 待ち受けアドレス（フラグが優先） |
| `-max-body-bytes` | `1048576`（1 MiB） | `POST /v1/scan` と `POST /`（JSON-RPC）のボディ上限 |
| `-max-concurrent-scans` | `2` | 同時に実行するスキャン数。超過分は待機する |
| `-max-queued-scans` | `32` | 待機できるリクエスト数。超過分は 503（負の値で待機なし） |
| `-scan-timeout` | `30s` | 1 回のスキャンの制限時間（待機時間を含む） |
| `-config` / `BETTERLEAKS_SERVER_CONFIG` | なし | 検出ルールを定義した betterleaks の TOML ファイルのパス。指定しない場合は組み込みルールを使う（フラグが優先、[独自の検出ルール](#独自の検出ルール)） |
| `-pii-config` / `BETTERLEAKS_SERVER_PII_CONFIG` | なし | PII サービスの独自パターンのファイル（YAML）。ここに書いた種別をカテゴリで選べるようにする（フラグが優先、`-pii-url` が必要、[独自の個人情報パターン](#独自の個人情報パターン)） |
| `-allowed-hosts` | なし | `Host` / `Origin` で追加で受け付けるホスト名や IP（カンマ区切り） |
| `-pii-url` / `BETTERLEAKS_SERVER_PII_URL` | なし | PII 検出サービスのベース URL（例: `http://pii:3000`）。指定すると個人情報もマスクする（フラグが優先） |
| `-pii-categories` / `BETTERLEAKS_SERVER_PII_CATEGORIES` | なし | マスクする個人情報のカテゴリをカンマ区切りで指定する（例: `general,phone,email`、`all`）。リクエストはこの中からしか選べず、指定のないリクエストにはこのカテゴリを使う。フラグは繰り返し指定でき、指定するとこの環境変数より優先する。`-pii-url` が必要 |

認証はないため、ループバック以外にバインドすると警告ログを出す。

### Docker

GitHub Actions の `docker` ワークフローを手動で実行すると、テストのあと `linux/amd64` と `linux/arm64` のイメージをビルドし、`ghcr.io/kai17-a/betterleaks-server` に公開する。push やプルリクエストでは実行されない。

```sh
gh workflow run docker.yml --ref main
```

付くタグは、実行時に選んだブランチやタグで決まる。

| 実行対象 | タグ |
| --- | --- |
| ブランチ（例: `main`） | `main`、`sha-<コミット>` |
| 安定版のタグ（例: `v1.2.3`） | `1.2.3`、`1.2`、`latest`、`sha-<コミット>` |
| プレリリースのタグ（例: `v1.2.3-rc.1`） | `1.2.3-rc.1`、`sha-<コミット>` |

イメージは既定で非公開のため、取得には `read:packages` 権限を持つトークンでの `docker login ghcr.io` が必要（またはパッケージを公開設定にする）。

```sh
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/kai17-a/betterleaks-server:main
```

- コンテナ内では `0.0.0.0:8080` で待ち受ける（`BETTERLEAKS_SERVER_ADDR` で変更可）。ホスト側の公開は上のように `127.0.0.1` に限定する。
- `Host` の検証はコンテナでも有効。ホストから `localhost:8080` で呼ぶ分には追加設定は不要だが、別のコンテナからサービス名で呼ぶ場合は `-allowed-hosts scanner` のように名前を許可する。
- Kubernetes の HTTP プローブは Pod の IP 宛てになるため、`httpHeaders` で `Host: localhost` を付ける。
- `Host` の検証は認証ではない。ネットワーク越しに使う場合は、到達範囲の制限や認証付きのプロキシを別途用意する。
- 最悪入力でのメモリ消費（下記）に合わせて、コンテナのメモリ上限を設定する。
- 実行ユーザーは非 root（UID 65532）。

### 独自の検出ルール

betterleaks の設定ファイル（TOML）を `-config` か `BETTERLEAKS_SERVER_CONFIG` で指定すると、社員番号のような独自のパターンも検出してマスクできる。書式は betterleaks（gitleaks 互換）の設定ファイルと同じ。

```toml
# betterleaks.toml
[extend]
useDefault = true   # 組み込みルールも使う

[[rules]]
id = "employee-id"
description = "社員番号"
regex = 'EMP-[0-9]{6}'
```

- `[extend]` の `useDefault = true` を書くと、組み込みルールにこのファイルのルールを追加する。書かない場合は、このファイルのルールだけで検出する。組み込みルールの一部を外すには `disabledRules = ["generic-api-key"]` のように指定する。
- 追加したルールは `GET /v1/rules` に表示され、一致した箇所は `[REDACTED:employee-id]` のようにルールの ID でマスクされる。
- 設定は起動時に 1 回だけ読み込む。ファイルが読めない、TOML や正規表現が不正、ルールが 1 つもない、といった場合はエラーを出して起動を中止する。
- 全体の `[[allowlists]]` のうち、`paths` などリクエストの属性で本文全体を除外する指定（betterleaks の `prefilter`）は適用しない。`path` は送信者が指定する値のため、これで本文全体のマスクを止められないようにしている。組み込みルールにある `go.sum`、`package-lock.json`、画像ファイルなどの除外も同じく適用しない。見つかった値に対する除外（`regexes`、`stopwords`、ルール個別の許可リスト）は適用する。
- `filter` の式（全体と各ルール）は検出時に初めて評価される。式が不正な場合は起動を中止せず、その式による除外だけが行われない（検出したものはマスクする）。

Docker Compose では、ホストのファイルを読み取り専用でマウントし、そのパスを環境変数で渡す。

```yaml
services:
  betterleaks-server:
    # ...
    volumes:
      - ./betterleaks.toml:/config/betterleaks.toml:ro
    environment:
      BETTERLEAKS_SERVER_CONFIG: /config/betterleaks.toml
```

ルールを変更したら、イメージを再ビルドせずにコンテナを再起動すれば反映される。

```sh
docker compose restart betterleaks-server
```

コンテナは UID 65532 で動くため、ファイルはその UID から読める権限（例: `644`）にしておく。

### スキャンの仕組みと上限値

本文は 64 KiB の区画に分け、32 KiB ずつ重ねてスキャンする。ライブラリの処理コストは 1 回に渡すテキスト内の検出件数の二乗と「検出数 × 行の長さ」で増えるため、区画に分けることで行の長さに関係なく上限が決まる。改行のない長い段落やミニファイ済みのファイルもそのまま受け付ける。

- 区画の境界をまたぐシークレットは、重なり部分で検出する。重なりは、マッチとルールが参照する前後の文脈（最大で前後 8 KiB ずつ）が 1 つの区画に収まる大きさにしている。
- 本文全体を 1 回でスキャンした場合と結果が完全に一致する保証はない。32 KiB を超える単一のシークレット（巨大な鍵ブロックなど）や、離れた場所の部品を組み合わせるルールは、境界で分断されると検出できないことがある。
- 既定値での実測（CPU 4 個に制限したコンテナ、[perf/README.md](perf/README.md) の手順）: 4 KB のプロンプトで約 1 ミリ秒、通常の文章やコード 1 MB で約 0.2 秒。上限いっぱいの悪意ある入力（1 MB 全体がトークン）は 1 件で約 7 秒。同じ入力を 4 件同時に送ると、2 件ずつ処理して全体で約 16 秒、最大メモリ約 650 MB。4 KB のプロンプトは、同時に送っても毎秒約 3,400 件で頭打ちになり、待機数（`-max-queued-scans`）を超えた分は 503 になる。

## 個人情報（PII）の検出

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
- 日本語の文章を前提にしている。英語の文章での精度は確かめていない。NER は確率的に判定するため、見逃しも誤検出もある。入力と出力の例は [docs/EXAMPLES.md](docs/EXAMPLES.md) にある。

PII サービスの実測（手元の環境）: 4 KB で約 0.07 秒、100 KB で約 2 秒、1 MB で約 14 秒。メモリは約 0.9〜1 GB、上限いっぱいの悪意ある入力では約 1.3 GB。リクエストを 1 件ずつ処理するため、4 KB のプロンプトでも毎秒約 15 件が上限になる。大きな本文が重なると後のリクエストは待たされ、1 MB の本文を 2 件ずつ送り続けている間は、4 KB のプロンプトの約 9 割が 503 になり、残りも 30 秒近く待たされる。上限いっぱいの悪意ある入力（1 MB 全体がトークン）は `-scan-timeout` 以内に終わらず、503 になる。NER の前に、パターンで見つけた値（メールアドレスや電話番号など）を空白に置き換えて精度を上げている。置き換えた値がマスク対象にならない場合（その種別を選んでいない、スコアが閾値未満など）は、その下の氏名などを見逃さないよう、その区画だけ NER をもう一度実行する。そのため、選んでいない種別の値（`/v1/scan` の既定では URL など）を含む本文は、解析に最大で約 2 倍の時間がかかる。`-scan-timeout`（既定 30 秒）にはこの待ち時間も含まれる。PII サービスは、待っているリクエストが `PII_MAX_WAITING` 件を超えた場合と、届いてから `PII_ANALYZE_TIMEOUT_SECONDS` 以内に解析が終わらない場合に 503 を返し、それ以上は解析しない。呼び出し側が諦めたリクエストの解析が溜まらないようにするため。

PII サービスの設定（環境変数）:

| 環境変数 | 既定値 | 説明 |
| --- | --- | --- |
| `PII_SERVICE_ADDR` / `PII_SERVICE_PORT` | `0.0.0.0` / `3000` | 待ち受けアドレス |
| `PII_SCORE_THRESHOLD` | `0.4` | スコアがこの値未満の検出を捨てる |
| `PII_SERVICE_MAX_BODY_BYTES` | `16777216` | リクエストボディの上限 |
| `PII_ANALYZE_TIMEOUT_SECONDS` | `30` | リクエストが届いてから解析が終わるまでの制限時間。待ち時間を含む。`-scan-timeout` 以下にする |
| `PII_MAX_WAITING` | `8` | 実行中の解析を待てるリクエストの数。超えたリクエストは 503 |
| `PII_CUSTOM_RECOGNIZERS` | なし | 独自パターンのファイル（YAML）のパス。[独自の個人情報パターン](#独自の個人情報パターン) |

PII サービスは外部と通信しない。Presidio がメールアドレスや URL の判定に使う公開サフィックスリストは、イメージのビルド時に取得して同梱する。

### 独自の個人情報パターン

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

### Host / Origin の検証

DNS リバインディングなどブラウザ経由のアクセスを防ぐため、`Host` と `Origin`（付いている場合）が `localhost`、ループバック IP、`-allowed-hosts` のいずれでもないリクエストは 403 で拒否する。`-addr` に特定のホストを指定した場合はそのホストも許可される。`0.0.0.0` のようなワイルドカードにバインドする場合は `-allowed-hosts` の指定が必要。

## API

呼び出し側（AI エージェントなど）に渡すための詳細な仕様は [docs/API.md](docs/API.md) にある。

### `GET /healthz`

```json
{"status":"ok"}
```

### `GET /v1/rules`

読み込まれている検出ルール（ID 昇順）。

```json
{"rules":[{"id":"github-pat","description":"...","tags":[]}],"count":466}
```

### `POST /v1/scan`

`Content-Type: application/json` が必須。

| フィールド | 型 | 説明 |
| --- | --- | --- |
| `content` | string | 必須。スキャン対象の文字列 |
| `path` | string | 任意。パス依存のルール・許可リストに使う仮想ファイル名。`.` に正規化される値（`.`、`a/..` など）と 1024 バイトを超える値は不可 |
| `redact` | bool | 任意。既定は `true` で、`findings` の `secret` と `match` を `REDACTED` に置換する。`false` で生の値を返す |
| `pii_categories` | string[] | 任意。マスクする個人情報のカテゴリ。`["all"]` で全部、`[]` で個人情報を対象にしない。PII 検出が有効なときだけ指定できる |

```sh
curl -s -X POST http://127.0.0.1:8080/v1/scan \
  -H 'Content-Type: application/json' \
  -d '{"content":"token = \"...\"","path":"conf/app.env","redact":true}'
```

```json
{
  "detected": true,
  "redacted_content": "token = \"[REDACTED:github-pat]\"",
  "findings": [
    {
      "rule_id": "github-pat",
      "description": "...",
      "start_line": 1,
      "end_line": 1,
      "start_column": 10,
      "end_column": 49,
      "match": "REDACTED",
      "secret": "REDACTED",
      "file": "conf/app.env",
      "entropy": 5.17,
      "confidence": "high",
      "tags": [],
      "fingerprint": "conf/app.env:github-pat:1"
    }
  ],
  "count": 1
}
```

| フィールド | 説明 |
| --- | --- |
| `detected` | シークレットか個人情報が 1 件以上見つかったか |
| `redacted_content` | シークレットを `[REDACTED:<ルールID>]`、個人情報を `[REDACTED:<種別>]` に置き換えた本文。`redact` の値に関係なく常にマスクされる |
| `findings` | 検出の一覧。行は 1 始まり、列は 1 始まりの**バイト**位置（終端を含む）で、本文全体に対する位置 |
| `confidence` | ルールの確度（`high` / `medium` / `low`。未設定のルールは空文字） |
| `pii_findings` | 個人情報の検出の一覧（`entity_type`、`score`、`findings` と同じ形式の行・列）。値そのものは返さない。PII 検出が無効なら `[]` |
| `pii_count` | `pii_findings` の件数 |

`redacted_content` のマスクは次のルールで行う。

- ルールがマッチした範囲全体を置き換える。たとえばパスワード入りの接続 URI は URI ごと置き換わる（同じ URI 内の別の認証情報を残さないため）。
- base64 などでエンコードされたシークレットは、エンコード済みの部分を置き換える。
- 複数の部品で成立するルール（API キーとアプリケーション ID の組など）は、部品もそれぞれ置き換える。
- 検出したシークレットと同じ文字列（8 バイト以上）が本文の別の場所にあれば、そこも置き換える。

パスだけで判定するルールに `path` が一致した場合は、`detected` が `true` になるが本文に置き換える箇所はない。スキャンがタイムアウトやキャンセルで終わった場合は 503 を返し、途中までマスクした本文は返さない。

エラーは `{"error":"..."}` 形式。

| ステータス | 条件 |
| --- | --- |
| 400 | 不正な JSON、未知のフィールド、`content` が空、`path` が不正、`pii_categories` が不正またはサーバーの `-pii-categories` の範囲外、PII 検出が無効なのに `pii_categories` を指定 |
| 403 | `Host` または `Origin` が許可されていない |
| 413 | ボディが上限超過 |
| 415 | `Content-Type` が `application/json` でない |
| 503 | 待機数の上限超過（`Retry-After` 付き）、スキャンのタイムアウト、リクエストのキャンセル、PII サービスのエラー |

未定義のパス（404）と不正なメソッド（405）は `net/http` 標準のプレーンテキスト応答になる。

### `POST /`（Kong ai-sanitizer 用 JSON-RPC）

Kong AI Gateway の `ai-sanitizer` プラグインが外部の PII サービス（`kong/ai-pii-service`）を呼ぶときの JSON-RPC 2.0（method `llm.v1.sanitizePrompt`）を受け付ける。ai-sanitizer の送り先をこのサーバーに向けると、検出は betterleaks、リクエスト本文の書き換えは Kong が行う。

```yaml
plugins:
  - name: ai-sanitizer
    config:
      host: betterleaks-server   # -allowed-hosts で許可しておく
      port: 8080
      scheme: http
      anonymize: [credentials]
      recover_redacted: false
      skip_logging_sanitized_items: true
```

- 各メッセージの `sanitized_text` は、同じ本文を同じカテゴリで `POST /v1/scan` に送ったときの `redacted_content` と同一。ただし、同じリクエストのほかのメッセージで見つかったシークレットも、そのまま現れればマスクする。
- シークレットは常に betterleaks のルールでマスクする。PII 検出が有効なら、`params.anonymize` で指定したカテゴリの個人情報もマスクする（`all` / `all_and_credentials` で全部。`anonymize` がなければ全部。対応していないカテゴリは無視する）。`custom_patterns` と `options` は無視する。
- 応答に生のシークレットや個人情報は含まない。`analyzer_results[].original_text` は常に `"REDACTED"` のため、Kong の `recover_redacted` は使えない（`false` にする）。
- エラーも HTTP 200 で返し、JSON-RPC の `error` に入れる。`id` はリクエストの値をそのまま返す。
- `Content-Type: application/json` が必須。`Host` / `Origin` の検証もほかのエンドポイントと同じく適用される。

この JSON-RPC の形式は Kong の公開ドキュメントに載っておらず、Kong AI Gateway 2.3.3 の実装と ai-pii-service v0.3.1 の応答に合わせている。また ai-sanitizer はユーザーのメッセージだけを送っている可能性があり、ツールの結果（エージェントが読んだファイルなど）が対象にならないことがある。詳細は [docs/API.md](docs/API.md#post-kong-ai-sanitizer-用-json-rpc) を参照。

## 仕様メモ

- 既定では betterleaks のデフォルト設定（組み込みルール）を使用し、`-config` で独自の設定ファイルに置き換えたり追加したりできる。ルールに `validate` があっても、シークレットの有効性検証（外部への HTTP 通信）は行わない。
- リクエスト本文やシークレットはログに出力しない。アクセスログはメソッド、パス、ステータス、所要時間のみ。
- 本文は信頼できない入力として扱うため、`betterleaks:allow` / `gitleaks:allow` コメントによる検出の抑制は無効にしている。
- betterleaks の検出対象は、トークンや鍵など機械的な形を持つシークレット。文章で書かれたパスワード（「パスワードは ... です」）は検出しない。個人情報は、PII 検出を有効にした場合だけ対象になる。
- `"redact": false` を指定すると、レスポンスの `findings` に検出したシークレットがそのまま含まれる。
- `path` はパス依存のルールや許可リストの判定に使われるため、検出結果に影響する（全体の `paths` による除外は適用しない）。信頼できない送信者が指定した `path` をそのまま渡さない。

## 開発

| ディレクトリ | 内容 |
| --- | --- |
| `cmd/betterleaks-server/` | コマンドの起動（フラグと環境変数の読み込み） |
| `internal/server/` | HTTP API（`/v1/scan`、JSON-RPC、Host / Origin の検証、同時実行数の制限） |
| `internal/scan/` | betterleaks によるシークレットの検出とマスク |
| `internal/pii/` | PII のカテゴリと、PII 検出サービスのクライアント |
| `presidio/` | PII 検出サービス（Python） |
| `e2e/` | コンテナで起動したサーバーに対するテスト |
| `perf/` | 負荷試験（k6）。Go のベンチマークは `internal/scan/bench_test.go` |

```sh
go test -race ./...

# PII サービス（初回は日本語モデルのダウンロードに時間がかかる）
docker build --target test -t betterleaks-pii-test presidio
docker run --rm betterleaks-pii-test

# API サーバーとして起動し、実際に HTTP リクエストを送るテスト
./e2e/run.sh

# 性能の測定（ベンチマークと負荷試験。perf/README.md）
go test -run '^$' -bench . -benchmem ./internal/scan/
./perf/run.sh
```

`./e2e/run.sh` は、2 つのイメージをビルドし、`e2e/compose.yaml` の 4 つのサーバー（PII の既定、環境変数でカテゴリを絞ったもの、PII サービスに接続できないもの、PII 検出なし）を 127.0.0.1:18080〜18083 で起動して、`go test -tags e2e ./e2e/` を実行し、終わったら止める。起動済みのサーバーに対しては `go test -tags e2e ./e2e/` だけを実行すればよい。GitHub Actions では、Pull Request ごと（Markdown と `docs/` だけの変更を除く）と手動実行で、ワークフロー `integration`（`.github/workflows/integration.yml`）が、Go の単体テスト、このテスト、PII サービスのテストを実行する。

Dependabot（`.github/dependabot.yml`）が、betterleaks（`go.mod`）と presidio-analyzer（`presidio/requirements.txt`）の新しいバージョンを週に 1 回確認し、更新の Pull Request を作る。ほかの依存関係は対象にしない。presidio-analyzer の更新では、spaCy と日本語モデルとの組み合わせを `integration` のテストで確かめる。

## ライセンス

[MIT License](LICENSE)
