# e2e テスト

betterleaks-server と PII サービスをコンテナで起動し、HTTP リクエストを送って確かめる。

```sh
./e2e/run.sh                   # ビルド、起動、テスト、停止
go test -tags e2e ./e2e/       # 起動済みのサーバーに対して実行
```

GitHub Actions では `.github/workflows/integration.yml` の `e2e` ジョブが、Pull Request ごと（Markdown と `docs/` だけの変更を除く）と手動実行で実行する。

## サーバー

| ポート | 設定 |
| --- | --- |
| 18080 | PII 検出あり（既定のカテゴリ） |
| 18081 | `BETTERLEAKS_SERVER_PII_CATEGORIES=email,phone` |
| 18082 | PII サービスに接続できない |
| 18083 | PII 検出なし |

## テスト一覧

| テスト | 送り先 | 内容 |
| --- | --- | --- |
| `TestHealthzAndRules` | 18080 | `/healthz`、`/v1/rules` |
| `TestScanMasksSecretsAndPersonalData` | 18080 | シークレット、氏名、電話番号、メールアドレス、住所、マイナンバーのマスク。日付は残る |
| `TestScanPIICategories` | 18080 | `pii_categories`: `["phone"]`、`["date"]`、`[]` |
| `TestScanJapanesePublicNumbers` | 18080 | 日本の公的番号 8 種類。番号の種類を示す語がないものは残る |
| `TestScanRedactFalseReturnsSecrets` | 18080 | `redact: false` |
| `TestScanBadRequests` | 18080 | 400、415、413 |
| `TestHostHeaderIsChecked` | 18080 | 許可していない `Host` で 403 |
| `TestSanitizePrompt` | 18080 | JSON-RPC のマスク、`analyzer_results`、`identified_pii` |
| `TestSanitizePromptAnonymize` | 18080 | `anonymize` の指定 |
| `TestSanitizePromptErrors` | 18080 | JSON-RPC のエラーコード |
| `TestCategoriesLimitedByEnvironment` | 18081 | email と phone だけをマスク。範囲外の指定は 400 |
| `TestFailsClosedWithoutPIIService` | 18082 | 503、`-32000`。PII を使わない指定は成功 |
| `TestWithoutPIIDetection` | 18083 | シークレットだけをマスク。`pii_categories` は 400 |
| `TestConcurrentRequests` | 18080 | 8 件の同時リクエスト |

## テストケース

`<トークン>` はテスト中で組み立てるダミーの GitHub トークン、`↵` は改行。

### `TestHealthzAndRules`

| リクエスト | 期待する結果 |
| --- | --- |
| `GET /healthz` | 200 |
| `GET /v1/rules` | `count` と `rules` の件数が一致し、`github-pat` を含む |

### `TestScanMasksSecretsAndPersonalData`

`POST /v1/scan`

| 入力（`content`） | 期待する `redacted_content` |
| --- | --- |
| `担当は山田太郎です。電話は090-1234-5678、メールはtaro@example.com。↵住所は東京都千代田区丸の内1-1-1、マイナンバーは123456789018です。↵トークンは<トークン>、日付は2026年12月16日。` | `担当は[REDACTED:PERSON]です。電話は[REDACTED:PHONE_NUMBER]、メールは[REDACTED:EMAIL_ADDRESS]。↵住所は[REDACTED:LOCATION]、マイナンバーは[REDACTED:JP_MY_NUMBER]です。↵トークンは[REDACTED:github-pat]、日付は2026年12月16日。` |

あわせて確かめること:

- `detected` が `true`、`count` が 1、ルールが `github-pat`
- `findings` の `secret` が `REDACTED` で、`match` にトークンを含まない
- `pii_findings` が `PERSON`、`PHONE_NUMBER`、`EMAIL_ADDRESS`、`LOCATION`、`JP_MY_NUMBER` の順
- 電話番号の `start_line`、`start_column`、`end_column` が本文中の位置を指す

### `TestScanPIICategories`

`POST /v1/scan`、入力は `山田太郎の電話は090-1234-5678、2026年12月16日に連絡。`

| `pii_categories` | 期待する `redacted_content` |
| --- | --- |
| `["phone"]` | `山田太郎の電話は[REDACTED:PHONE_NUMBER]、2026年12月16日に連絡。` |
| `["date"]` | `山田太郎の電話は090-1234-5678、[REDACTED:DATE_TIME]に連絡。` |
| `[]` | 入力のまま |

### `TestScanJapanesePublicNumbers`

`POST /v1/scan`

| 入力 | マスクされる種類 |
| --- | --- |
| `運転免許証番号は123456789012です` | `JP_DRIVER_LICENSE` |
| `パスポート番号はTK1234567です` | `JP_PASSPORT` |
| `基礎年金番号は1234-567890です` | `JP_PENSION_NUMBER` |
| `在留カード番号はAB12345678CDです` | `JP_RESIDENCE_CARD` |
| `住民票コードは12345678901です` | `JP_RESIDENT_CODE` |
| `保険者番号は06123456です` | `JP_HEALTH_INSURANCE` |
| `口座は普通1234567です` | `JP_BANK_ACCOUNT` |
| `雇用保険被保険者番号は1234-567890-1です` | `JP_EMPLOYMENT_INSURANCE` |
| `注文番号123456789012、型番TK1234567、在庫数1234567個` | なし（入力のまま） |

### `TestScanRedactFalseReturnsSecrets`

| 入力 | 期待する結果 |
| --- | --- |
| `{"content": "token=<トークン>", "redact": false}` | `findings` の `secret` が生のトークン。`redacted_content` にはトークンを含まない |

### `TestScanBadRequests`

`POST /v1/scan`。どれも応答に `error` を含む。

| 入力 | 期待するステータス |
| --- | --- |
| `{"content":`（壊れた JSON） | 400 |
| `{"content":"x","foo":1}`（未知のフィールド） | 400 |
| `{"content":""}`（空の本文） | 400 |
| `{"content":"x","pii_categories":["emial"]}`（未知のカテゴリ） | 400 |
| `Content-Type: text/plain` | 415 |
| 1 MiB を超える本文 | 413 |

### `TestHostHeaderIsChecked`

| 入力 | 期待するステータス |
| --- | --- |
| `Host: evil.example` で `POST /v1/scan` | 403 |

### `TestSanitizePrompt`

`POST /`、`llm.v1.sanitizePrompt`、`anonymize` なし

| 入力（`params.text`） | 期待する `sanitized_text` |
| --- | --- |
| msg_id 1: `山田太郎です。電話は090-1234-5678、トークンは<トークン>` | `[REDACTED:PERSON]です。電話は[REDACTED:PHONE_NUMBER]、トークンは[REDACTED:github-pat]` |
| msg_id 2: `こんにちは` | `こんにちは` |

あわせて確かめること:

- `id` が要求と同じ 7
- `analyzer_results` の `start`、`end`（文字単位）が `山田太郎`、`090-1234-5678`、トークンを指し、種類が `PERSON`、`PHONE_NUMBER`、`PASSWORD`
- `original_text` に元の値が出ない
- `identified_pii` が `["credentials", "general", "phone"]`

### `TestSanitizePromptAnonymize`

`POST /`、入力は `山田太郎の電話は090-1234-5678、トークンは<トークン>`

| `anonymize` | 期待する `sanitized_text` |
| --- | --- |
| `["credentials"]` | `山田太郎の電話は090-1234-5678、トークンは[REDACTED:github-pat]` |
| `["phone"]` | `山田太郎の電話は[REDACTED:PHONE_NUMBER]、トークンは[REDACTED:github-pat]` |
| `["ssn", "general"]` | `[REDACTED:PERSON]の電話は090-1234-5678、トークンは[REDACTED:github-pat]`（`ssn` は無視） |

### `TestSanitizePromptErrors`

`POST /`。どれも HTTP 200 で JSON-RPC のエラーを返す。

| 入力 | 期待するエラーコード |
| --- | --- |
| `{"jsonrpc":"2.0",`（壊れた JSON） | `-32700` |
| メソッドが `llm.v1.unknown` | `-32601` |
| `msg_id` のないメッセージ | `-32602` |
| `"anonymize": "all"`（配列でない） | `-32602` |

### `TestCategoriesLimitedByEnvironment`

送り先は 18081（`email,phone` に限定）、入力は `山田太郎 taro@example.com 090-1234-5678`

| リクエスト | 期待する結果 |
| --- | --- |
| `/v1/scan`、`pii_categories` なし | `山田太郎 [REDACTED:EMAIL_ADDRESS] [REDACTED:PHONE_NUMBER]` |
| `/v1/scan`、`["all"]` | 同上 |
| `/v1/scan`、`["general"]` | 400（エラーに `general` を含む） |
| JSON-RPC、`anonymize` なし、`["all"]`、`["general", "email", "phone"]` | どれも `山田太郎 [REDACTED:EMAIL_ADDRESS] [REDACTED:PHONE_NUMBER]` |

### `TestFailsClosedWithoutPIIService`

送り先は 18082（PII サービスに接続できない）

| リクエスト | 期待する結果 |
| --- | --- |
| `/v1/scan`、`山田太郎の電話は090-1234-5678` | 503、`error` が `PII analysis failed`。応答に `山田` や `090` を含まない |
| JSON-RPC、同じ本文 | エラー `-32000`、`result` なし。応答に `山田` を含まない |
| `/v1/scan`、`token=<トークン>`、`pii_categories: []` | 200、`token=[REDACTED:github-pat]` |
| JSON-RPC、`token=<トークン>`、`anonymize: ["credentials"]` | `token=[REDACTED:github-pat]` |

### `TestWithoutPIIDetection`

送り先は 18083（PII 検出なし）、入力は `山田太郎のトークンは<トークン>`

| リクエスト | 期待する結果 |
| --- | --- |
| `/v1/scan` | `山田太郎のトークンは[REDACTED:github-pat]`、`pii_findings` が `[]`、`pii_count` が 0 |
| `/v1/scan`、`pii_categories: ["general"]` | 400 |
| JSON-RPC | `山田太郎のトークンは[REDACTED:github-pat]` |

### `TestConcurrentRequests`

| 入力 | 期待する結果 |
| --- | --- |
| `担当は山田太郎、電話は090-1234-0000` 〜 `0007` の 8 件を同時に `/v1/scan` へ | 8 件とも 200 で `担当は[REDACTED:PERSON]、電話は[REDACTED:PHONE_NUMBER]` |
