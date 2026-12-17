# betterleaks-server

[betterleaks](https://github.com/betterleaks/betterleaks) v1.10.1 を Go パッケージとして組み込んだ、ローカル用のシークレット検出 API サーバー。LLM に送る前のテキストからシークレットを取り除く前段フィルターとして使える。

[Presidio](https://github.com/microsoft/presidio) を使った PII 検出サービス（`presidio/`）を組み合わせると、氏名や電話番号などの個人情報も同時にマスクできる。

## 主な機能

- `POST /v1/scan`: シークレットと個人情報を検出し、マスクした本文（`redacted_content`）を返す
- `POST /`: Kong AI Gateway の `ai-sanitizer` から呼べる JSON-RPC
- 独自の検出ルール（betterleaks の TOML）と、独自の個人情報パターン（YAML）を追加できる
- PII サービスに接続できないときは、マスクしていない本文を返さずにエラーにする

## すぐに試す

### Docker Compose でシークレットと個人情報をマスクする

空のディレクトリに以下の内容を `compose.yaml` として保存する。betterleaks-server は GitHub Container Registry（GHCR）のイメージを使う。PII サービスは初回起動時に GitHub からソースを取得してビルドするため、起動まで数分かかる。

```yaml
services:
  betterleaks-server:
    image: ghcr.io/kai17-a/betterleaks-server:main
    command:
      - -allowed-hosts=betterleaks-server
      - -pii-url=http://pii:3000
      - -pii-categories=all
    ports:
      - "127.0.0.1:8080:8080"
    networks: [default, pii]
    depends_on:
      pii:
        condition: service_healthy
    restart: unless-stopped

  pii:
    build: https://github.com/Kai17-a/betterleaks-server.git#main:presidio
    networks: [pii]
    healthcheck:
      test: ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:3000/health')"]
      interval: 10s
      timeout: 5s
      start_period: 60s
      retries: 3
    restart: unless-stopped

networks:
  pii:
    internal: true
```

保存したディレクトリで起動し、サンプルの氏名と電話番号がマスクされることを確認する。

```sh
docker compose up -d
curl -s -X POST http://127.0.0.1:8080/v1/scan \
  -H 'Content-Type: application/json' \
  -d '{"content":"山田太郎です。電話は090-1234-5678"}'
# => "redacted_content":"[REDACTED:PERSON]です。電話は[REDACTED:PHONE_NUMBER]"
```

リポジトリをクローン済みの場合は、ルートの [compose.yaml](compose.yaml) を使って `docker compose up -d --build` で両サービスをローカルビルドできる。

### Go でシークレットだけを検出する

```sh
go run ./cmd/betterleaks-server   # 127.0.0.1:8080 で待ち受け
```

認証はない。ネットワーク越しに使う場合は、到達範囲の制限や認証付きのプロキシを別途用意する。

## ドキュメント

| 文書 | 内容 |
| --- | --- |
| [docs/USAGE.md](docs/USAGE.md) | 起動と設定、Docker、独自の検出ルール、Host / Origin の検証、スキャンの仕組み |
| [docs/PII.md](docs/PII.md) | 個人情報の検出、カテゴリ、PII サービスの設定、独自の個人情報パターン |
| [docs/API.md](docs/API.md) | API の仕様（呼び出し側の AI エージェントなどに渡す） |
| [docs/EXAMPLES.md](docs/EXAMPLES.md) | 入力と出力の例 |
| [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) | ディレクトリ構成、テスト、CI |
| [perf/README.md](perf/README.md) | 性能の測定と結果 |

## 開発

```sh
go test -race ./...
./e2e/run.sh      # コンテナで起動したサーバーに対するテスト
./perf/run.sh     # 負荷試験
```

詳しくは [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) を参照。

## ライセンス

[MIT License](LICENSE)
