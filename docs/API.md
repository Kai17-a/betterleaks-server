# betterleaks-server API 仕様

テキストに含まれるシークレット（API トークン、秘密鍵、パスワード入りの接続 URI など）を検出し、マスクした本文を返す HTTP API。LLM など外部にテキストを渡す前の前段フィルターとして使う。サーバーを PII 検出付きで起動している場合は、氏名や電話番号などの個人情報もマスクする（[個人情報（PII 検出）](#個人情報pii-検出)）。

この文書だけで API を呼び出せるよう、仕様をすべて記載している。

## 概要

| 項目 | 値 |
| --- | --- |
| ベース URL | `http://127.0.0.1:8080`（既定値。運用環境に合わせて読み替える） |
| プロトコル | HTTP/1.1、JSON（UTF-8） |
| 認証 | なし |
| エンドポイント | `POST /v1/scan`、`GET /v1/rules`、`GET /healthz`、`POST /`（Kong ai-sanitizer 用 JSON-RPC） |

### すべてのリクエストに共通の条件

- `Host` ヘッダーのホスト名は `localhost`、ループバック IP（`127.0.0.1`、`::1` など）、またはサーバー側で許可された名前でなければならない。それ以外は 403。ポート番号は判定に使わない。
- `Origin` ヘッダーを付ける場合、そのホスト名にも同じ条件が適用される。`Origin: null` は 403。`Origin` を付けなければ判定しない。
- CORS ヘッダーは返さない。ブラウザから別オリジンとして呼び出す用途には対応していない。

## 典型的な使い方（LLM の前段フィルター）

1. 送信したいテキストを `POST /v1/scan` の `content` に入れて送る。
2. ステータスが 200 なら、**元のテキストの代わりに `redacted_content` を LLM に渡す**。
3. ステータスが 200 以外なら、**元のテキストを LLM に渡さない**（マスクできていないため）。503 は時間をおいて再試行できる。
4. 検出の有無で処理を分けたい場合は `detected` を見る。

複数のテキスト（会話履歴の各メッセージなど）を扱う場合は、テキストごとに 1 リクエストを送る。一括送信の API はない。

```sh
curl -s -X POST http://127.0.0.1:8080/v1/scan \
  -H 'Content-Type: application/json' \
  -d '{"content":"デプロイ用のトークンは <GitHubトークン> です。\n確認をお願いします。"}'
```

```json
{
  "detected": true,
  "redacted_content": "デプロイ用のトークンは [REDACTED:github-pat] です。\n確認をお願いします。",
  "findings": [
    {
      "rule_id": "github-pat",
      "description": "Uncovered a GitHub Personal Access Token, potentially leading to unauthorized repository access and sensitive content exposure.",
      "start_line": 1,
      "end_line": 1,
      "start_column": 35,
      "end_column": 74,
      "match": "REDACTED",
      "secret": "REDACTED",
      "file": "",
      "entropy": 5.171928,
      "confidence": "high",
      "tags": [],
      "fingerprint": ":github-pat:1"
    }
  ],
  "count": 1
}
```

## `POST /v1/scan`

テキストをスキャンし、検出結果とマスク済みの本文を返す。

### リクエスト

ヘッダー `Content-Type: application/json` が必須（`; charset=utf-8` などのパラメーターは付けてよい）。

ボディは JSON オブジェクト 1 つ。下記以外のフィールドがあると 400 になる。

| フィールド | 型 | 必須 | 既定値 | 説明 |
| --- | --- | --- | --- | --- |
| `content` | string | 必須 | — | スキャン対象のテキスト。空文字は不可 |
| `redact` | boolean | 任意 | `true` | `findings` 内の `secret` と `match` をマスクするか。`redacted_content` には影響しない |
| `path` | string | 任意 | `""` | 仮想ファイル名。指定しないことを推奨（下記参照） |
| `pii_categories` | array of string | 任意 | 下記参照 | マスクする個人情報のカテゴリ。[PII 検出](#個人情報pii-検出)が有効なときだけ指定できる（無効なら 400） |

制約:

- ボディ全体は既定で 1 MiB（1,048,576 バイト）まで。超えると 413。
- 行の長さに制限はない。改行のない長い文章もそのまま送れる。
- `path` に `.`、`./`、`a/..` など `.` に正規化される値は指定できない（400）。
- `path` は 1024 バイトまで（超えると 400）。検出ごとに `file` と `fingerprint` に含まれるため。

`path` について: ファイルの内容をスキャンする場合に、ファイル名で判定するルールや除外設定を働かせるための項目。値によっては特定のルールの検出が**抑制される**。プロンプトや会話文など、ファイルに由来しないテキストでは指定しない。第三者が決めた値をそのまま渡さない。

### レスポンス（200）

| フィールド | 型 | 説明 |
| --- | --- | --- |
| `detected` | boolean | シークレットか個人情報が 1 件以上見つかったか。`count > 0 \|\| pii_count > 0` と同じ |
| `redacted_content` | string | 検出箇所を置き換えた本文。検出がなければ `content` と同一 |
| `findings` | array | シークレットの検出の一覧。位置の昇順。検出がなければ `[]` |
| `count` | integer | `findings` の件数 |
| `pii_findings` | array | 個人情報の検出の一覧。位置の昇順。検出がない、または PII 検出が無効なら `[]` |
| `pii_count` | integer | `pii_findings` の件数 |

`findings` の各要素:

| フィールド | 型 | 説明 |
| --- | --- | --- |
| `rule_id` | string | 検出したルールの ID（例: `github-pat`）。`GET /v1/rules` の `id` に対応 |
| `description` | string | ルールの説明（英語） |
| `start_line` | integer | マッチ開始行。1 始まり。行は `\n` で区切る（`\r` は行内の 1 バイトとして数える） |
| `end_line` | integer | マッチ終了行。1 始まり |
| `start_column` | integer | 開始行内でのマッチ開始位置。1 始まりの**バイト**位置（UTF-8） |
| `end_column` | integer | 終了行内でのマッチ最終バイトの位置。1 始まりの**バイト**位置で、その位置を含む |
| `match` | string | ルールがマッチした文字列。`redact` が `true` なら常に `"REDACTED"` |
| `secret` | string | マッチのうちシークレットにあたる部分。`redact` が `true` なら `"REDACTED"` |
| `file` | string | リクエストの `path`。未指定なら `""` |
| `entropy` | number | シークレットのシャノンエントロピー |
| `confidence` | string | ルールの確度。`"high"`、`"medium"`、`"low"` のいずれか。未設定のルールは `""` |
| `tags` | array of string | 補足情報。エンコードされた値から検出した場合は `"decoded:base64"`、`"decode-depth:1"` などが入る。なければ `[]` |
| `fingerprint` | string | `<path>:<rule_id>:<start_line>` 形式の識別子 |

`pii_findings` の各要素（値そのものは含まない）:

| フィールド | 型 | 説明 |
| --- | --- | --- |
| `entity_type` | string | 種別（例: `PERSON`、`PHONE_NUMBER`）。[PII 検出](#個人情報pii-検出)の表を参照 |
| `score` | number | 確からしさ（0〜1） |
| `start_line`、`end_line`、`start_column`、`end_column` | integer | `findings` と同じ形式の位置（行は 1 始まり、列は 1 始まりのバイト位置で終端を含む） |

位置についての注意:

- 行・列は `content` 全体に対する位置。
- 列は文字数ではなくバイト数。日本語は 1 文字 3 バイト、絵文字は 4 バイトで数える。文字単位で扱う言語（JavaScript、Python の `str` など）でそのまま添字に使うとずれる。本文の書き換えは自前で行わず、`redacted_content` を使う。
- 位置はシークレットではなく**マッチ全体**を指す。マッチはシークレットより広いことがある（例: 接続 URI 全体）。
- エンコードされた値から検出した場合、位置は `content` 内のエンコード済みの部分を指し、`match` と `secret` はデコード後の値になる。
- `path` だけで判定するルールによる検出は、位置がすべて 0 になる。

### `redacted_content` の仕様

`redact` の値に関係なく、常にマスクされる。

- 置き換え後の文字列は `[REDACTED:<rule_id>]`（例: `[REDACTED:github-pat]`）。シークレットがルール ID の一部と偶然一致する場合のみ `[REDACTED]` になる。
- 個人情報は `[REDACTED:<entity_type>]`（例: `[REDACTED:PERSON]`）に置き換える。
- ルールが**マッチした範囲全体**を 1 つの目印に置き換える。パスワード入りの接続 URI は、ホスト名なども含めて URI ごと置き換わる。
- マッチの前後にある空白や改行は残す。
- 重なり合う検出は 1 つの目印にまとめ、最も手前で最も広い検出のルール ID を使う。個人情報とシークレットが重なった場合は、シークレットのルール ID を使う。
- base64、16 進、パーセントエンコード、Unicode エスケープで包まれたシークレットは、エンコード済みの部分を置き換える。
- 複数の部品で成立するルール（API キーとアプリケーション ID の組など）は、部品もそれぞれ置き換える。
- 検出したシークレットと同じ文字列（8 バイト以上）が本文の別の場所にあれば、そこも置き換える。
- 置き換え箇所以外は 1 バイトも変更しない。
- パスだけで判定するルールに `path` が一致した場合は、`detected` が `true` になるが、本文に置き換える箇所はない。

例:

| `content` | `redacted_content` |
| --- | --- |
| `トークン<GitHubトークン>を使う` | `トークン[REDACTED:github-pat]を使う` |
| `接続先は postgres://user:<パスワード>@db.example.internal:5432/app です。` | `接続先は [REDACTED:generic-credential-uri] です。` |
| `DATABASE_URL=https://user:<パスワード>@git.example.internal/repo?token=abc` | `DATABASE_URL=[REDACTED:generic-credential-uri]` |
| 複数行の `-----BEGIN RSA PRIVATE KEY-----` 〜 `-----END RSA PRIVATE KEY-----` | `[REDACTED:private-key]` |

`redacted_content` を受け取る LLM には、`[REDACTED:...]` が「機密情報を取り除いた跡」であり、元の値は取得できないことを伝えておくとよい。

### `redact` による違い

| | `redact: true`（既定） | `redact: false` |
| --- | --- | --- |
| `redacted_content` | マスク済み | マスク済み（同じ） |
| `findings[].secret` | `"REDACTED"` | 生のシークレット |
| `findings[].match` | `"REDACTED"` | 生のマッチ文字列 |
| `findings[].file`、`fingerprint` | 検出したシークレットと一致する部分を `REDACTED` に置換 | `path` をそのまま含む |

`redact: false` のレスポンスには生のシークレットが含まれる。ログに残したり LLM に渡したりしない。

### 検出がない場合

```json
{"detected":false,"redacted_content":"普通の文章です。","findings":[],"count":0,"pii_findings":[],"pii_count":0}
```

## 個人情報（PII 検出）

サーバーを PII 検出サービス付きで起動している場合（`-pii-url`）、シークレットに加えて個人情報もマスクする。日本語の文章を前提にしている。

| カテゴリ | `entity_type` | 内容 |
| --- | --- | --- |
| `general` | `PERSON`、`LOCATION`、`ORGANIZATION`、`POSTAL_CODE` | 氏名、地名・住所、組織名、郵便番号（`〒` 付き、または「郵便番号」などの語の近く） |
| `phone` | `PHONE_NUMBER` | 電話番号（日本・米国・英国） |
| `email` | `EMAIL_ADDRESS` | メールアドレス |
| `creditcard` | `CREDIT_CARD` | クレジットカード番号（チェックサムが正しいもの） |
| `crypto` | `CRYPTO` | ビットコインアドレス |
| `ip` | `IP_ADDRESS` | IP アドレス |
| `bank` | `IBAN_CODE`、`JP_BANK_ACCOUNT` | IBAN、銀行口座番号（「口座」「普通」「当座」などの語の後）、ゆうちょ銀行の記号・番号 |
| `nationalid` | `JP_MY_NUMBER`、`JP_PENSION_NUMBER`、`JP_RESIDENCE_CARD`、`JP_RESIDENT_CODE`、`JP_EMPLOYMENT_INSURANCE` | マイナンバー（チェックデジットが正しく、「マイナンバー」「個人番号」などの語の近くにあるもの）、基礎年金番号、在留カード番号、住民票コード、雇用保険被保険者番号（在留カード番号以外は、番号の種類を示す語の後にあるもの） |
| `driverlicense` | `JP_DRIVER_LICENSE` | 運転免許証番号（「免許」の語の後） |
| `passport` | `JP_PASSPORT` | 旅券番号（「旅券」「パスポート」の語の後） |
| `medical` | `JP_HEALTH_INSURANCE` | 健康保険証の保険者番号、記号・番号（「保険者番号」「保険証」の語の後） |
| `date` | `DATE_TIME` | 日付・時刻 |
| `nrp` | `NRP` | 国籍・宗教・政治的な立場 |
| `url`、`domain` | `URL` | URL・ドメイン名 |
| `custom`（ほか運用者が決めた名前） | 運用者が追加した種別（例: `EMPLOYEE_ID`） | サーバーの `-pii-config` で追加した独自パターン。運用者が設定した場合だけ使える |
| `all` | 上のすべて（追加した種別を含む） | |

- `POST /v1/scan` で `pii_categories` を省略すると、`date`、`nrp`、`url`（`domain`）以外のカテゴリをマスクする。`[]` を指定すると個人情報は対象にせず、PII サービスも呼ばない。未知のカテゴリ名は 400。
- サーバーを `-pii-categories`（環境変数 `BETTERLEAKS_SERVER_PII_CATEGORIES`）付きで起動した場合、そのカテゴリが両方のエンドポイントの既定と上限になる。`pii_categories` で範囲外のカテゴリを指定すると 400、`["all"]` は範囲内のすべてを意味する。JSON-RPC の `anonymize` は、範囲外のカテゴリを無視する。
- 独自パターンの種別は、既定のカテゴリ（`general` など）に追加された場合を除き、`pii_categories` の省略時にはマスクしない。`custom` など、そのカテゴリを指定する。
- PII 検出が無効なサーバーでは、`pii_findings` は常に `[]` になる。
- PII サービスが使えない場合は 503（`PII analysis failed`）を返し、マスクしていない本文は返さない。
- 個人情報の検出は確率的な判定のため、見逃しも誤検出もある。英語の文章での精度は確かめていない。入力と出力の例は [EXAMPLES.md](EXAMPLES.md) にある。

## `POST /`（Kong ai-sanitizer 用 JSON-RPC）

Kong AI Gateway の `ai-sanitizer` プラグインの外部サービスとして使うための受け口。ai-sanitizer は送り先のパスを変えられないため、ルート `/` で受ける。プロトコルは JSON-RPC 2.0、method は `llm.v1.sanitizePrompt`。

この形式は Kong の公開ドキュメントに載っていない。Kong AI Gateway 2.3.3（`kong/llm/tools/jsonrpc_client.lua`）と `kong/ai-pii-service` v0.3.1 の実際の応答に合わせているため、Kong の更新で変わるおそれがある。

### Kong 側の設定

```yaml
plugins:
  - name: ai-sanitizer
    config:
      host: betterleaks-server
      port: 8080
      scheme: http
      anonymize: [credentials]
      recover_redacted: false
      skip_logging_sanitized_items: true
```

- `host` に指定した名前は、サーバー側で `-allowed-hosts` に入れて許可する（`Host` ヘッダーの検証のため）。
- `recover_redacted` は `false` にする。応答の `original_text` は生の値ではないため、元に戻せない。
- `skip_logging_sanitized_items` は `true` を推奨する。

### リクエスト

ヘッダー `Content-Type: application/json` が必須。ボディの上限は `POST /v1/scan` と同じ（既定 1 MiB）。

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "llm.v1.sanitizePrompt",
  "params": {
    "text": [
      {"msg_id": 1, "text": "デプロイ用のトークンは <GitHubトークン> です。"},
      {"msg_id": 2, "text": "hello"}
    ],
    "anonymize": ["credentials"],
    "custom_patterns": null,
    "options": {"redact_type": "placeholder"}
  }
}
```

| フィールド | 型 | 必須 | 説明 |
| --- | --- | --- | --- |
| `jsonrpc` | string | 必須 | `"2.0"` |
| `id` | string または number | 必須 | 応答の `id` にそのまま返す。`null` や省略（通知）は不可 |
| `method` | string | 必須 | `"llm.v1.sanitizePrompt"` |
| `params.text` | array | 必須 | メッセージの一覧。空配列は可 |
| `params.text[].msg_id` | any | 必須 | 応答にそのまま返す。`null` は不可 |
| `params.text[].text` | string | 必須 | スキャン対象の本文。空文字は可（スキャンせずそのまま返す） |
| `params.anonymize` | array of string | 任意 | PII 検出が有効なとき、マスクする個人情報のカテゴリ（[個人情報（PII 検出）](#個人情報pii-検出)）。`all` / `all_and_credentials` で全部、省略で全部。`credentials` やこのサーバーが対応していないカテゴリ（`ssn` など）は無視する。シークレットは指定にかかわらず常にマスクする。配列でなければ -32602 |
| `custom_patterns`、`options` | — | 任意 | 無視する |

未知のフィールドは無視する。

### レスポンス

HTTP ステータスは常に 200（`Host` / `Origin` の検証による 403 を除く）。

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "text": [
      {
        "msg_id": 1,
        "sanitized_text": "デプロイ用のトークンは [REDACTED:github-pat] です。",
        "detected_language": "",
        "analyzer_results": [
          {
            "start": 12,
            "end": 52,
            "original_text": "REDACTED",
            "redact_text": "[REDACTED:github-pat]",
            "entity_type": "PASSWORD",
            "detected_language": ""
          }
        ]
      },
      {"msg_id": 2, "sanitized_text": "hello", "detected_language": "", "analyzer_results": []}
    ],
    "identified_pii": ["credentials"],
    "anonymized_pii": ["credentials"],
    "detected_languages": [],
    "duration": 1
  }
}
```

| フィールド | 型 | 説明 |
| --- | --- | --- |
| `result.text[].msg_id` | any | リクエストの `msg_id` |
| `result.text[].sanitized_text` | string | マスク済みの本文。同じ本文を同じカテゴリで `POST /v1/scan` に送ったときの `redacted_content` と同一（[`redacted_content` の仕様](#redacted_content-の仕様)を参照）。ただし、同じリクエストのほかのメッセージで見つかったシークレットも、この本文にそのまま現れればマスクする |
| `result.text[].analyzer_results` | array | 置き換えた箇所の一覧。位置の昇順。なければ `[]` |
| `analyzer_results[].start`、`end` | integer | 元の本文で置き換えた範囲。0 始まりの**コードポイント**位置で、`end` は含まない |
| `analyzer_results[].original_text` | string | 常に `"REDACTED"`。生のシークレットや個人情報は返さない |
| `analyzer_results[].redact_text` | string | 置き換え後の目印（`[REDACTED:<rule_id>]` または `[REDACTED:<entity_type>]`） |
| `analyzer_results[].entity_type` | string | シークレットは `"PASSWORD"`（ai-pii-service が `credentials` に使う値）、個人情報はその種別（`PERSON` など） |
| `detected_language`、`detected_languages` | string、array | 言語判定はしないため、常に `""` と `[]` |
| `result.identified_pii`、`anonymized_pii` | array of string | マスクしたもののカテゴリ（シークレットは `credentials`、個人情報は `phone` など）。昇順で重複なし。なければ `[]` |
| `result.duration` | integer | 処理時間（ミリ秒） |

### エラー

エラーも HTTP 200 で、JSON-RPC の `error` に入れて返す。`id` を読み取れなかった場合は `null` になる。いずれかのメッセージのスキャンに失敗した場合は、全体をエラーにし、途中までの結果は返さない。

```json
{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"method not found"}}
```

| `code` | `message` | 原因 | 再試行 |
| --- | --- | --- | --- |
| -32700 | `invalid JSON request body` | JSON として不正 | 不可 |
| -32700 | `request body must contain a single JSON value` | JSON の後ろに余分なデータがある | 不可 |
| -32600 | `Content-Type must be application/json` | `Content-Type` がない、または JSON でない | 不可 |
| -32600 | `request body too large` | ボディが上限を超えた | 不可 |
| -32600 | `request must be a JSON-RPC 2.0 object` | オブジェクトでない（バッチ配列を含む）、フィールドの型が違う | 不可 |
| -32600 | `id must be a string or a number` | `id` がない、`null`、またはその他の型 | 不可 |
| -32600 | `jsonrpc must be "2.0"` | `jsonrpc` が `"2.0"` でない | 不可 |
| -32601 | `method not found` | `method` が `llm.v1.sanitizePrompt` でない | 不可 |
| -32602 | `params.text must be an array of {msg_id, text}` | `params` または `params.text` がない、型が違う | 不可 |
| -32602 | `each params.text entry needs msg_id and text` | `msg_id` または `text` がない | 不可 |
| -32603 | `scan failed` | サーバー内部のエラー | 可 |
| -32000 | `too many concurrent scans` | 待機中のリクエストが上限に達した | 可 |
| -32000 | `scan timed out` | 待機とスキャンの合計が制限時間を超えた | 可 |
| -32000 | `scan canceled` | クライアントが接続を切った | 可 |
| -32000 | `PII analysis failed` | PII サービスに接続できない、またはエラーを返した | 可 |

### 注意点

- 1 リクエストのメッセージは順にスキャンし、制限時間（既定 30 秒）は全メッセージの合計に適用される。
- ai-sanitizer がユーザーのメッセージだけを送り、ツールの結果（エージェントが読んだファイルなど）を送らない可能性がある（未確認）。その場合、ツールの結果に含まれるシークレットはマスクされない。

## `GET /v1/rules`

読み込まれている検出ルールの一覧を返す。ID の昇順。

```json
{
  "rules": [
    {
      "id": "1password-secret-key",
      "description": "Uncovered a possible 1Password secret key, potentially compromising access to secrets in vaults.",
      "tags": []
    }
  ],
  "count": 466
}
```

| フィールド | 型 | 説明 |
| --- | --- | --- |
| `rules[].id` | string | ルール ID。`findings[].rule_id` と目印の `<rule_id>` に対応 |
| `rules[].description` | string | ルールの説明（英語） |
| `rules[].tags` | array of string | ルールのタグ。なければ `[]` |
| `count` | integer | ルールの件数 |

## `GET /healthz`

サーバーが応答できる状態かを返す。

```json
{"status":"ok"}
```

## エラー

下表のエラーは `Content-Type: application/json; charset=utf-8` で、次の形式のボディを返す。

```json
{"error":"content is required"}
```

| ステータス | `error` の値 | 原因 | 再試行 |
| --- | --- | --- | --- |
| 400 | `invalid JSON request body` | JSON として不正、未知のフィールドがある、型が違う、ボディが空 | 不可（リクエストを直す） |
| 400 | `request body must contain a single JSON object` | JSON オブジェクトの後ろに余分なデータがある | 不可 |
| 400 | `content is required` | `content` がない、または空文字 | 不可 |
| 400 | `path must name a file` | `path` が `.` に正規化される | 不可 |
| 400 | `path must be at most 1024 bytes` | `path` が 1024 バイトを超える | 不可 |
| 400 | `unknown PII category "<名前>"` | `pii_categories` に未知のカテゴリがある | 不可 |
| 400 | `PII category "<名前>" is not enabled on this server` | `pii_categories` に、サーバーの `-pii-categories` の範囲外のカテゴリがある | 不可 |
| 400 | `pii_categories requires PII detection, which is not enabled` | PII 検出が無効なサーバーに `pii_categories` を指定した | 不可 |
| 403 | `host not allowed` | `Host` が許可されていない | 不可 |
| 403 | `origin not allowed` | `Origin` が許可されていない | 不可 |
| 413 | `request body too large` | ボディが上限を超えた | 不可（分割して送る） |
| 415 | `Content-Type must be application/json` | `Content-Type` がない、または JSON でない | 不可 |
| 500 | `scan failed` | サーバー内部のエラー | 可 |
| 503 | `too many concurrent scans` | 待機中のリクエストが上限に達した。`Retry-After: 1` ヘッダー付き | 可 |
| 503 | `scan timed out` | 待機とスキャンの合計が制限時間（既定 30 秒）を超えた | 可 |
| 503 | `scan canceled` | クライアントが接続を切った | 可 |
| 503 | `PII analysis failed` | PII サービスに接続できない、またはエラーを返した | 可 |

次の 2 つは JSON ではなくプレーンテキストで返る。

| ステータス | 原因 |
| --- | --- |
| 404 | 存在しないパス |
| 405 | メソッドが違う（`Allow` ヘッダーに使えるメソッドが入る） |

200 以外のレスポンスに `redacted_content` は含まれない。途中までマスクした本文を返すことはない。

テキストを分割して送る場合の注意: 分割位置をまたぐシークレットは検出できない。行や段落の区切りで分け、1 つの値が途中で切れないようにする。

## 処理時間と同時実行

- 数 KB のテキストは約 1 ミリ秒、通常の文章やコード 1 MB は約 0.2 秒で返る。
- 検出件数が極端に多い入力（1 MB 全体がトークンで埋まっているなど）は、1 件で 7 秒程度かかることがある。
- 同時に実行するスキャンは既定で 2 件。それを超えたリクエストは待機し（既定で 32 件まで）、待機枠も埋まると 503 を返す。
- クライアント側のタイムアウトは、サーバーの制限時間（既定 30 秒）より少し長くする。
- PII 検出が有効な場合は、個人情報の検出に時間がかかる（目安: 4 KB で約 0.07 秒、100 KB で約 2 秒、1 MB で約 14 秒）。PII サービスはリクエストを 1 件ずつ処理するため、大きな本文が重なると制限時間を超えて 503 になることがある。1 MB 全体がトークンで埋まっているような入力は、制限時間内に終わらず 503 になる。

## 検出できるもの・できないもの

検出できるもの（例）:

- 形式の決まった API トークンやアクセスキー（GitHub、AWS、Slack、Stripe など。ルールは 466 個）
- PEM 形式の秘密鍵
- ユーザー名とパスワードを含む接続 URI
- 上記が base64 などでエンコードされたもの

検出できないもの:

- 文章で書かれたパスワード（「パスワードは ... です」「password is ...」）
- 氏名、メールアドレス、電話番号、住所、クレジットカード番号などの個人情報（PII 検出を有効にした場合は、[個人情報（PII 検出）](#個人情報pii-検出)の範囲で検出する）
- 形式に特徴のない社内の機密情報

`detected` が `false` でも、テキストに機密情報が含まれていないことの保証にはならない。

その他の制約:

- 本文は 64 KiB ごとに分け、32 KiB ずつ重ねてスキャンする。32 KiB を超える単一のシークレットや、離れた場所の値を組み合わせて判定するルールは、検出できないことがある。
- 本文中の `betterleaks:allow` / `gitleaks:allow` コメントは無視する（検出は抑制されない）。
- 検出したシークレットが実際に有効かどうかの確認（外部サービスへの問い合わせ）は行わない。
- リクエストの内容やシークレットはサーバーのログに記録しない。
