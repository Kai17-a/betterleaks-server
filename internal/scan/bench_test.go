package scan

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"sync"
	"testing"
)

// The benchmarks measure what a request to POST /v1/scan costs on the secret
// side: scanning the content window by window, then masking the findings and
// every other verbatim occurrence of their secrets.
//
//	go test -run '^$' -bench . -benchmem ./internal/scan/
//
// Inputs are generated from a fixed seed, so runs are comparable with
// benchstat. Secrets are assembled at runtime; no literal token is in the repo.

var benchSizes = []int{4 << 10, 64 << 10, 256 << 10, 1 << 20}

// benchInputs are the kinds of content, from what a prompt usually holds to
// the worst a sender can make.
var benchInputs = []struct {
	name string
	gen  func(r *rand.Rand, size int) string
}{
	{"prose", genProse},
	{"code", genCode},
	{"minified", genMinified},
	{"tokens", genTokens},
}

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

func randString(r *rand.Rand, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = alnum[r.IntN(len(alnum))]
	}
	return string(b)
}

func fakeGitHubToken(r *rand.Rand) string { return "ghp_" + randString(r, 36) }

// fill repeats parts chosen by next until size bytes, then cuts at size.
func fill(size int, next func(b *strings.Builder)) string {
	var b strings.Builder
	b.Grow(size + 1024)
	for b.Len() < size {
		next(&b)
	}
	return b.String()[:size]
}

var proseLines = []string{
	"本日の打ち合わせでは、来期の開発計画とリリース時期について確認しました。",
	"The service receives a prompt, removes secrets and personal data, and forwards the rest.",
	"検索結果の表示が遅いという問い合わせがあり、原因を調べたところキャッシュの設定が漏れていました。",
	"Please review the attached design document before the meeting on Thursday.",
	"テストの手順書を更新し、確認する項目に境界値のケースを追加しました。",
}

// genProse is ordinary text with no secrets.
func genProse(r *rand.Rand, size int) string {
	return fill(size, func(b *strings.Builder) {
		b.WriteString(proseLines[r.IntN(len(proseLines))])
		b.WriteByte('\n')
	})
}

// genCode is source code with a secret every few hundred lines.
func genCode(r *rand.Rand, size int) string {
	n := 0
	return fill(size, func(b *strings.Builder) {
		n++
		switch {
		case n%300 == 0:
			fmt.Fprintf(b, "\tclient := github.NewClient(%q)\n", fakeGitHubToken(r))
		case n%10 == 0:
			fmt.Fprintf(b, "func handle%d(w http.ResponseWriter, r *http.Request) {\n", n)
		default:
			fmt.Fprintf(b, "\tif err := process(ctx, items[%d], %q); err != nil {\n\t\treturn err\n\t}\n", n, randString(r, 8))
		}
	})
}

// genMinified is one long line of minified JavaScript without secrets.
func genMinified(r *rand.Rand, size int) string {
	return fill(size, func(b *strings.Builder) {
		fmt.Fprintf(b, "function %s(a,b){return a.map(function(c){return c.%s+b})};var %s=%d;",
			randString(r, 3), randString(r, 4), randString(r, 2), r.IntN(100000))
	})
}

// genTokens is the worst case: the whole content is distinct secrets on one
// line, so every window is full of findings and every finding is on a line
// as long as the window.
func genTokens(r *rand.Rand, size int) string {
	return fill(size, func(b *strings.Builder) {
		b.WriteString(fakeGitHubToken(r))
		b.WriteByte(' ')
	})
}

var (
	benchScannerOnce sync.Once
	benchScanner     *BetterleaksScanner
	benchScannerErr  error
)

func newBenchScanner(b *testing.B) *BetterleaksScanner {
	b.Helper()
	benchScannerOnce.Do(func() {
		benchScanner, benchScannerErr = NewBetterleaksScanner(context.Background(), "")
	})
	if benchScannerErr != nil {
		b.Fatal(benchScannerErr)
	}
	return benchScanner
}

func sizeName(n int) string {
	if n >= 1<<20 {
		return fmt.Sprintf("%dMiB", n>>20)
	}
	return fmt.Sprintf("%dKiB", n>>10)
}

// BenchmarkScan covers the whole secret side of a request: Content, then
// NewLiterals and Redact as the server calls them.
func BenchmarkScan(b *testing.B) {
	sc := newBenchScanner(b)
	ctx := context.Background()
	for _, in := range benchInputs {
		for _, size := range benchSizes {
			content := in.gen(rand.New(rand.NewPCG(1, 2)), size)
			b.Run(in.name+"/"+sizeName(size), func(b *testing.B) {
				b.SetBytes(int64(len(content)))
				b.ReportAllocs()
				var found int
				for b.Loop() {
					res, err := Content(ctx, sc, content, "")
					if err != nil {
						b.Fatal(err)
					}
					Redact(content, res.Masks, NewLiterals(res.Secrets))
					found = len(res.Detections)
				}
				b.ReportMetric(float64(found), "findings/op")
			})
		}
	}
}

// BenchmarkRedact isolates masking for content full of secrets.
func BenchmarkRedact(b *testing.B) {
	sc := newBenchScanner(b)
	for _, size := range benchSizes {
		content := genTokens(rand.New(rand.NewPCG(1, 2)), size)
		res, err := Content(context.Background(), sc, content, "")
		if err != nil {
			b.Fatal(err)
		}
		b.Run("tokens/"+sizeName(size), func(b *testing.B) {
			b.SetBytes(int64(len(content)))
			b.ReportAllocs()
			for b.Loop() {
				Redact(content, res.Masks, NewLiterals(res.Secrets))
			}
		})
	}
}

// TestBenchInputs keeps the generated inputs honest: the right size, and the
// worst case actually full of findings.
func TestBenchInputs(t *testing.T) {
	for _, in := range benchInputs {
		if got := len(in.gen(rand.New(rand.NewPCG(1, 2)), 4096)); got != 4096 {
			t.Errorf("%s: len = %d, want 4096", in.name, got)
		}
	}
	sc, err := NewBetterleaksScanner(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	count := func(content string) int {
		res, err := Content(context.Background(), sc, content, "")
		if err != nil {
			t.Fatal(err)
		}
		return len(res.Detections)
	}
	if n := count(genTokens(rand.New(rand.NewPCG(1, 2)), 4096)); n < 90 {
		t.Errorf("tokens 4KiB: %d findings, want at least 90", n)
	}
	if n := count(genProse(rand.New(rand.NewPCG(1, 2)), 4096)); n != 0 {
		t.Errorf("prose 4KiB: %d findings, want none", n)
	}
	if n := count(genCode(rand.New(rand.NewPCG(1, 2)), 64<<10)); n == 0 {
		t.Error("code 64KiB: no findings, want the embedded tokens")
	}
}
