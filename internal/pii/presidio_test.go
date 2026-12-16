package pii

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPresidioAnalyzer(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/analyze" || r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "bad request line", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		// Offsets are code points, as Presidio (Python) counts them.
		_, _ = io.WriteString(w, `[{"entity_type":"PERSON","start":0,"end":4,"score":0.85},
			{"entity_type":"EMAIL_ADDRESS","start":9,"end":25,"score":1}]`)
	}))
	defer srv.Close()

	a, err := NewPresidioAnalyzer(srv.URL+"/", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	text := "山田太郎のメール taro@example.com"
	ents, err := a.Analyze(context.Background(), text, []string{"PERSON", "EMAIL_ADDRESS"})
	if err != nil {
		t.Fatal(err)
	}
	if got["text"] != text || got["language"] != "ja" {
		t.Errorf("request = %v", got)
	}
	if es, _ := got["entities"].([]any); len(es) != 2 {
		t.Errorf("entities = %v", got["entities"])
	}
	if len(ents) != 2 || text[ents[0].Start:ents[0].End] != "山田太郎" || text[ents[1].Start:ents[1].End] != "taro@example.com" {
		t.Fatalf("entities = %+v", ents)
	}
	if ents[0].Type != "PERSON" || ents[1].Score != 1 {
		t.Errorf("entities = %+v", ents)
	}
}

func TestPresidioAnalyzerErrors(t *testing.T) {
	secret := "山田太郎"
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{"server error", http.StatusInternalServerError, `{"error":"` + secret + `"}`},
		{"not json", http.StatusOK, `<html>` + secret},
		{"out of range", http.StatusOK, `[{"entity_type":"PERSON","start":0,"end":99,"score":1}]`},
		{"reversed", http.StatusOK, `[{"entity_type":"PERSON","start":3,"end":1,"score":1}]`},
		{"no type", http.StatusOK, `[{"entity_type":"","start":0,"end":1,"score":1}]`},
		// A 200 that is not one JSON array must not read as "nothing found".
		{"null", http.StatusOK, `null`},
		{"empty", http.StatusOK, ``},
		{"object", http.StatusOK, `{}`},
		{"string", http.StatusOK, `"` + secret + `"`},
		{"null entity", http.StatusOK, `[null]`},
		{"trailing data", http.StatusOK, `[] true`},
		{"second array", http.StatusOK, `[][]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.body)
			}))
			defer srv.Close()
			a, err := NewPresidioAnalyzer(srv.URL, srv.Client())
			if err != nil {
				t.Fatal(err)
			}
			_, err = a.Analyze(context.Background(), secret+"です", []string{"PERSON"})
			if err == nil {
				t.Fatal("want an error")
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("error leaks content: %v", err)
			}
		})
	}
}

func TestPresidioAnalyzerDoesNotFollowRedirects(t *testing.T) {
	var followed bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed = true
		_, _ = io.WriteString(w, "[]")
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/analyze", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	a, err := NewPresidioAnalyzer(srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Analyze(context.Background(), "山田太郎", []string{"PERSON"}); err == nil {
		t.Error("want an error for a redirect")
	}
	if followed {
		t.Error("the text was sent to the redirect target")
	}
}

func TestNewPresidioAnalyzerRejectsBadURL(t *testing.T) {
	for _, u := range []string{"", "localhost:3000", "ftp://host", "http://"} {
		if _, err := NewPresidioAnalyzer(u, nil); err == nil {
			t.Errorf("%q: want an error", u)
		}
	}
}
