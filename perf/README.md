# 性能の測定

Go のベンチマークでシークレット検出の処理単体を、k6 の負荷試験でコンテナに HTTP リクエストを送ったときの性能を測る。

## Go のベンチマーク

`internal/scan/bench_test.go` にある。`POST /v1/scan` のうちシークレット側の処理（区画ごとのスキャンとマスク）を、入力の種類とサイズ（4 KiB、64 KiB、256 KiB、1 MiB）ごとに測る。

```sh
go test -run '^$' -bench . -benchmem ./internal/scan/
# 変更の前後を比べる
go test -run '^$' -bench . -benchmem -count 10 ./internal/scan/ > old.txt
go run golang.org/x/perf/cmd/benchstat@latest old.txt new.txt
```

| 入力 | 内容 |
| --- | --- |
| `prose` | シークレットのない日本語と英語の文章 |
| `code` | ソースコード。約 300 行ごとにトークンが 1 つある |
| `minified` | 改行のないミニファイ済みの JavaScript |
| `tokens` | 最悪の入力。異なるトークンを改行なしで並べたもの |

入力は固定のシードで生成するため、実行ごとに同じになる。`findings/op` は検出したシークレットの件数。

## 負荷試験

`perf/compose.yaml` でサーバーを起動し、k6（`grafana/k6` のイメージ）からリクエストを送る。k6 をホストに入れる必要はない。

```sh
./perf/run.sh                     # イメージをビルドし、S1〜S5 を両方の構成で実行
./perf/run.sh s1 s4               # シナリオを選ぶ
TARGETS=nopii ./perf/run.sh s2    # 構成を選ぶ
SKIP_BUILD=1 ./perf/run.sh        # イメージをビルドしない
K6_ENV="-e DURATION=10s" ./perf/run.sh s1   # シナリオに値を渡す
```

| 構成（`TARGET`） | サービス | ホストのポート |
| --- | --- | --- |
| `nopii` | `server-no-pii`（シークレットだけ） | 18181 |
| `pii` | `server`（シークレットと個人情報、既定のカテゴリ）と `pii` | 18180 |

プロジェクト名とポートはルートの `compose.yaml` や e2e と別にしてあるため、同時に起動していても動く。

### シナリオ

| シナリオ | 内容 | 合格の条件 |
| --- | --- | --- |
| `s1-baseline.js` | 4 KiB のプロンプトを 1 件ずつ送る（30 秒、`DURATION` で変更） | p95 が `nopii` で 10 ms 未満、`pii` で 300 ms 未満。エラーと 503 がない |
| `s2-ramp.js` | 同時接続数を 1、2、4、8、16、32、64 と上げる（各 20 秒、`STEP_SECONDS` で変更） | なし（どこで頭打ちになるかを見る） |
| `s3-mixed.js` | ボディ上限（1 MiB）いっぱいの文章を 2 件ずつ送り続けながら、4 KiB のプロンプトを毎秒 5 件送る（`LARGE_KIB`、`DURATION` で変更） | なし（`alone` と `mixed` の小さいリクエストの差を見る） |
| `s4-worst.js` | 最悪の入力（ボディ上限いっぱいのトークン）を 1 件、次に 4 件同時（`CONCURRENT` で変更） | すべて 200 で返る（スキャンの制限時間 30 秒以内） |
| `s5-overload.js` | 256 KiB のプロンプトを毎秒 200 件、20 秒送り、その後 4 KiB を 1 件ずつ送る（`RATE`、`BODY_KIB` で変更） | 過負荷中の 503 の p95 が 1 秒未満。その後は 503 がない。503 以外のエラーがない |

プロンプトは、氏名、電話番号、メールアドレス、トークン 1 つと、残りを文章で埋めたもの。

### 結果

シナリオごとに、レイテンシの分位数、件数、503 の割合、503 以外のエラーの割合を表示し、`perf/results/` に保存する（Git では管理しない）。

- `<シナリオ>-<構成>.json`: k6 の集計結果
- `<シナリオ>-<構成>.txt`: サーバーの最大メモリ
- `environment.txt`: コミット、日時、ホスト、リソースの制限

最大メモリは、コンテナの cgroup の `memory.peak` から読む（cgroup v2 と systemd ドライバーの環境）。betterleaks-server はシナリオごとに再起動するため、そのシナリオの値になる。PII サービスは再起動しない（モデルの読み込みに時間がかかる）ため、それまでの全シナリオでの最大値になる。

### リソースの制限

結果を比べられるよう、コンテナの CPU とメモリを制限している。環境変数で変えられる。

| 環境変数 | 既定値 | 対象 |
| --- | --- | --- |
| `PERF_SERVER_CPUS` | `4` | betterleaks-server と PII サービスの CPU |
| `PERF_SERVER_MEM` | `2g` | betterleaks-server のメモリ |
| `PERF_PII_MEM` | `3g` | PII サービスのメモリ |
| `PERF_K6_CPUS` | `2` | k6 の CPU |

負荷をかける k6 とサーバーは同じマシンで動くため、結果はその環境での値になる。比べるときは `environment.txt` の条件をそろえる。
