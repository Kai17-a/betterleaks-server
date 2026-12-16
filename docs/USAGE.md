# 使い方

betterleaks-server の起動と設定。API の仕様は [API.md](API.md)、個人情報の検出は [PII.md](PII.md) にある。

## 起動と設定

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
| `-pii-config` / `BETTERLEAKS_SERVER_PII_CONFIG` | なし | PII サービスの独自パターンのファイル（YAML）。ここに書いた種別をカテゴリで選べるようにする（フラグが優先、`-pii-url` が必要、[独自の個人情報パターン](PII.md#独自の個人情報パターン)） |
| `-allowed-hosts` | なし | `Host` / `Origin` で追加で受け付けるホスト名や IP（カンマ区切り） |
| `-pii-url` / `BETTERLEAKS_SERVER_PII_URL` | なし | PII 検出サービスのベース URL（例: `http://pii:3000`）。指定すると個人情報もマスクする（フラグが優先） |
| `-pii-categories` / `BETTERLEAKS_SERVER_PII_CATEGORIES` | なし | マスクする個人情報のカテゴリをカンマ区切りで指定する（例: `general,phone,email`、`all`）。リクエストはこの中からしか選べず、指定のないリクエストにはこのカテゴリを使う。フラグは繰り返し指定でき、指定するとこの環境変数より優先する。`-pii-url` が必要 |

認証はないため、ループバック以外にバインドすると警告ログを出す。

## Docker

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
- 最悪入力でのメモリ消費（[スキャンの仕組みと上限値](#スキャンの仕組みと上限値)）に合わせて、コンテナのメモリ上限を設定する。
- 実行ユーザーは非 root（UID 65532）。

## 独自の検出ルール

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

## Host / Origin の検証

DNS リバインディングなどブラウザ経由のアクセスを防ぐため、`Host` と `Origin`（付いている場合）が `localhost`、ループバック IP、`-allowed-hosts` のいずれでもないリクエストは 403 で拒否する。`-addr` に特定のホストを指定した場合はそのホストも許可される。`0.0.0.0` のようなワイルドカードにバインドする場合は `-allowed-hosts` の指定が必要。

## スキャンの仕組みと上限値

本文は 64 KiB の区画に分け、32 KiB ずつ重ねてスキャンする。ライブラリの処理コストは 1 回に渡すテキスト内の検出件数の二乗と「検出数 × 行の長さ」で増えるため、区画に分けることで行の長さに関係なく上限が決まる。改行のない長い段落やミニファイ済みのファイルもそのまま受け付ける。

- 区画の境界をまたぐシークレットは、重なり部分で検出する。重なりは、マッチとルールが参照する前後の文脈（最大で前後 8 KiB ずつ）が 1 つの区画に収まる大きさにしている。
- 本文全体を 1 回でスキャンした場合と結果が完全に一致する保証はない。32 KiB を超える単一のシークレット（巨大な鍵ブロックなど）や、離れた場所の部品を組み合わせるルールは、境界で分断されると検出できないことがある。
- 既定値での実測（CPU 4 個に制限したコンテナ、[perf/README.md](../perf/README.md) の手順）: 4 KB のプロンプトで約 1 ミリ秒、通常の文章やコード 1 MB で約 0.2 秒。上限いっぱいの悪意ある入力（1 MB 全体がトークン）は 1 件で約 7 秒。同じ入力を 4 件同時に送ると、2 件ずつ処理して全体で約 16 秒、最大メモリ約 650 MB。4 KB のプロンプトは、同時に送っても毎秒約 3,400 件で頭打ちになり、待機数（`-max-queued-scans`）を超えた分は 503 になる。

## 仕様メモ

- 既定では betterleaks のデフォルト設定（組み込みルール）を使用し、`-config` で独自の設定ファイルに置き換えたり追加したりできる。ルールに `validate` があっても、シークレットの有効性検証（外部への HTTP 通信）は行わない。
- リクエスト本文やシークレットはログに出力しない。アクセスログはメソッド、パス、ステータス、所要時間のみ。
- 本文は信頼できない入力として扱うため、`betterleaks:allow` / `gitleaks:allow` コメントによる検出の抑制は無効にしている。
- betterleaks の検出対象は、トークンや鍵など機械的な形を持つシークレット。文章で書かれたパスワード（「パスワードは ... です」）は検出しない。個人情報は、PII 検出を有効にした場合だけ対象になる。
- `"redact": false` を指定すると、レスポンスの `findings` に検出したシークレットがそのまま含まれる。
- `path` はパス依存のルールや許可リストの判定に使われるため、検出結果に影響する（全体の `paths` による除外は適用しない）。信頼できない送信者が指定した `path` をそのまま渡さない。
