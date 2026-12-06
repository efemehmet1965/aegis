package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"aegis-phishing/config"
	"aegis-phishing/internal/model"
)

func boolPtr(b bool) *bool { return &b }

func newTestProvider(t *testing.T, h http.HandlerFunc, opts providerOptions) (*openAIProvider, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	opts.BaseURL = srv.URL + "/v1"
	if opts.Name == "" {
		opts.Name = "test"
	}
	if opts.Model == "" {
		opts.Model = "test-model"
	}
	if opts.Timeout == 0 {
		opts.Timeout = 2 * time.Second
	}
	if opts.MaxTokens == 0 {
		opts.MaxTokens = 256
	}
	return newOpenAICompatible(opts), srv
}

const safeJSON = `{"is_threat":false,"label":"safe","category":"safe","confidence":0.9,"risk_level":"safe","reasons":["ok"]}`

func TestBuildChatCompletionsURL(t *testing.T) {
	cases := []struct {
		name          string
		base          string
		allowInsecure bool
		want          string
		wantErr       bool
	}{
		{"plain", "https://api.example.com/v1", false, "https://api.example.com/v1/chat/completions", false},
		{"trailing slash", "https://api.example.com/v1/", false, "https://api.example.com/v1/chat/completions", false},
		{"missing scheme", "api.example.com/v1", false, "", true},
		{"query rejected", "https://api.example.com/v1?x=1", false, "", true},
		{"fragment rejected", "https://api.example.com/v1#x", false, "", true},
		{"userinfo rejected", "https://user:pass@api.example.com/v1", false, "", true},
		{"loopback http", "http://127.0.0.1:11434/v1", false, "http://127.0.0.1:11434/v1/chat/completions", false},
		{"localhost http", "http://localhost:11434/v1", false, "http://localhost:11434/v1/chat/completions", false},
		{"remote http", "http://api.example.com/v1", false, "", true},
		{"remote http allowed", "http://api.example.com/v1", true, "http://api.example.com/v1/chat/completions", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := buildChatCompletionsURL(tc.base, tc.allowInsecure)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAnalyzeSuccess(t *testing.T) {
	var calls atomic.Int32
	p, _ := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-key" {
			t.Errorf("auth = %q", got)
		}
		var req chatRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if req.Model != "test-model" || len(req.Messages) != 2 {
			t.Errorf("unexpected request: %+v", req)
		}
		if req.ResponseFormat != nil || req.Thinking != nil {
			t.Errorf("optional fields should be absent: %+v", req)
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + strconvQuote(safeJSON) + `}}]}`))
	}, providerOptions{APIKey: "test-key"})

	got, err := p.Analyze(context.Background(), "https://example.com", &model.PageFeatures{})
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if got.Provider != "test" || got.Label != "safe" || got.Category != "safe" {
		t.Fatalf("unexpected analysis: %+v", got)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestAnalyzeFencedJSON(t *testing.T) {
	p, _ := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		content := "```json\n" + safeJSON + "\n```"
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + strconvQuote(content) + `}}]}`))
	}, providerOptions{APIKey: "k"})
	got, err := p.Analyze(context.Background(), "https://example.com", &model.PageFeatures{})
	if err != nil || got.Label != "safe" {
		t.Fatalf("got=%+v err=%v", got, err)
	}
}

func TestAnalyzeMalformedJSONRetriesOnce(t *testing.T) {
	var calls atomic.Int32
	p, _ := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"not json"}}]}`))
	}, providerOptions{APIKey: "k"})
	if _, err := p.Analyze(context.Background(), "https://example.com", &model.PageFeatures{}); err == nil {
		t.Fatal("expected parse error")
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
}

func TestAnalyzeNoRetryOn401(t *testing.T) {
	var calls atomic.Int32
	p, _ := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"code":"unauthorized","message":"bad key"}}`))
	}, providerOptions{APIKey: "k"})
	_, err := p.Analyze(context.Background(), "https://example.com", &model.PageFeatures{})
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err = %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}
}

func TestAnalyzeRedactsErrorBody(t *testing.T) {
	long := strings.Repeat("secret-line\n", 200)
	p, _ := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusInternalServerError)
		body, _ := json.Marshal(map[string]any{
			"error": map[string]string{"code": "terms_not_accepted", "message": long},
		})
		_, _ = w.Write(body)
	}, providerOptions{APIKey: "k"})
	_, err := p.Analyze(context.Background(), "https://example.com", &model.PageFeatures{})
	if err == nil {
		t.Fatal("expected error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "terms_not_accepted") {
		t.Fatalf("error code missing: %s", msg)
	}
	if len(msg) > 400 {
		t.Fatalf("error not truncated: %d chars", len(msg))
	}
	if strings.Contains(msg, "\n") {
		t.Fatal("error contains newline")
	}
}

func TestAnalyzeMissingKeyDoesNotCallProvider(t *testing.T) {
	var calls atomic.Int32
	p, _ := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
	}, providerOptions{RequiresKey: true})
	if _, err := p.Analyze(context.Background(), "https://example.com", &model.PageFeatures{}); err == nil {
		t.Fatal("expected missing-key error")
	}
	if calls.Load() != 0 {
		t.Fatalf("calls = %d, want 0", calls.Load())
	}
}

func TestAnalyzeJSONMode(t *testing.T) {
	p, _ := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		var req chatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.ResponseFormat == nil || req.ResponseFormat.Type != "json_object" {
			t.Errorf("response_format = %+v", req.ResponseFormat)
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + strconvQuote(safeJSON) + `}}]}`))
	}, providerOptions{APIKey: "k", JSONMode: true})
	if _, err := p.Analyze(context.Background(), "https://example.com", &model.PageFeatures{}); err != nil {
		t.Fatalf("Analyze: %v", err)
	}
}

func TestAnalyzeThinkingOff(t *testing.T) {
	p, _ := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		var req chatRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Thinking == nil || *req.Thinking {
			t.Errorf("thinking = %+v, want false", req.Thinking)
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + strconvQuote(safeJSON) + `}}]}`))
	}, providerOptions{APIKey: "k", Thinking: boolPtr(false)})
	if _, err := p.Analyze(context.Background(), "https://example.com", &model.PageFeatures{}); err != nil {
		t.Fatalf("Analyze: %v", err)
	}
}

func TestAnalyzeRetryAfterZero(t *testing.T) {
	var calls atomic.Int32
	p, _ := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + strconvQuote(safeJSON) + `}}]}`))
	}, providerOptions{APIKey: "k"})
	start := time.Now()
	if _, err := p.Analyze(context.Background(), "https://example.com", &model.PageFeatures{}); err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
	if time.Since(start) > time.Second {
		t.Fatalf("Retry-After: 0 should not wait: %v", time.Since(start))
	}
}

func TestAnalyzeRetryAfterLongDoesNotRetry(t *testing.T) {
	var calls atomic.Int32
	p, _ := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	}, providerOptions{APIKey: "k"})
	if _, err := p.Analyze(context.Background(), "https://example.com", &model.PageFeatures{}); err == nil {
		t.Fatal("expected error")
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1", calls.Load())
	}
}

func TestAnalyzeContextCanceled(t *testing.T) {
	p, _ := newTestProvider(t, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":` + strconvQuote(safeJSON) + `}}]}`))
	}, providerOptions{APIKey: "k"})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := p.Analyze(ctx, "https://example.com", &model.PageFeatures{}); err == nil {
		t.Fatal("expected context error")
	}
	if time.Since(start) > 150*time.Millisecond {
		t.Fatalf("cancellation did not stop the request: %v", time.Since(start))
	}
}

func TestNewResolvesPreset(t *testing.T) {
	cfg := &config.Config{
		AIProvider:  "evren",
		AIBaseURL:   "https://evren-llmapi.ssyz.org.tr/v1",
		AIModel:     "deepseek-v4.1-flash",
		AIJSONMode:  "auto",
		AIThinking:  "off",
		AITimeout:   time.Second,
		AIMaxTokens: 4096,
	}
	p, ok := New(cfg).(*openAIProvider)
	if !ok {
		t.Fatalf("New returned %T", New(cfg))
	}
	if p.name != "evren" || p.jsonMode || p.thinking == nil || *p.thinking {
		t.Fatalf("unexpected provider: name=%q json=%v thinking=%v", p.name, p.jsonMode, p.thinking)
	}
}
