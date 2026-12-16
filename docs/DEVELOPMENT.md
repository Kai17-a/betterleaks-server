# 開発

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
