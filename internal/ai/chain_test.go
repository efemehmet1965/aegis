package ai

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"aegis-phishing/config"
	"aegis-phishing/internal/model"
)

type fakeProvider struct {
	name     string
	analysis *model.AIAnalysis
	err      error
	calls    int
}

func (f *fakeProvider) Analyze(context.Context, string, *model.PageFeatures) (*model.AIAnalysis, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return f.analysis, nil
}

func (f *fakeProvider) Name() string { return f.name }

func TestChainUsesFallback(t *testing.T) {
	primary := &fakeProvider{name: "evren", err: errors.New("quota")}
	fallback := &fakeProvider{name: "deepseek", analysis: &model.AIAnalysis{Provider: "deepseek", Label: "safe"}}
	chain := &chainProvider{primary: primary, fallback: fallback}

	got, err := chain.Analyze(context.Background(), "https://example.com", &model.PageFeatures{})
	if err != nil || got.Provider != "deepseek" {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	if primary.calls != 1 || fallback.calls != 1 {
		t.Fatalf("calls = %d/%d, want 1/1", primary.calls, fallback.calls)
	}
	if chain.Name() != "evren+deepseek" {
		t.Fatalf("name = %q", chain.Name())
	}
}

func TestChainBothFail(t *testing.T) {
	chain := &chainProvider{
		primary:  &fakeProvider{name: "a", err: errors.New("a-down")},
		fallback: &fakeProvider{name: "b", err: errors.New("b-down")},
	}
	_, err := chain.Analyze(context.Background(), "https://example.com", &model.PageFeatures{})
	if err == nil {
		t.Fatal("expected combined error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "a-down") || !strings.Contains(msg, "b-down") {
		t.Fatalf("combined error missing causes: %s", msg)
	}
}

func TestChainDoesNotFallbackOnContextError(t *testing.T) {
	fallback := &fakeProvider{name: "b", analysis: &model.AIAnalysis{Label: "safe"}}
	chain := &chainProvider{
		primary:  &fakeProvider{name: "a", err: context.Canceled},
		fallback: fallback,
	}
	_, err := chain.Analyze(context.Background(), "https://example.com", &model.PageFeatures{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if fallback.calls != 0 {
		t.Fatalf("fallback calls = %d, want 0", fallback.calls)
	}
}

func testConfig() *config.Config {
	return &config.Config{
		AIProvider:      "evren",
		AIBaseURL:       "https://evren-llmapi.ssyz.org.tr/v1",
		AIModel:         "deepseek-v4.1-flash",
		AIJSONMode:      "auto",
		AIThinking:      "off",
		AITimeout:       time.Second,
		AIMaxTokens:     4096,
		AIAllowInsecure: false,
	}
}

func TestNewWithoutFallbackReturnsPrimary(t *testing.T) {
	cfg := testConfig()
	if _, ok := New(cfg).(*chainProvider); ok {
		t.Fatal("fallback must be off by default")
	}
}

func TestNewWithFallbackReturnsChain(t *testing.T) {
	cfg := testConfig()
	cfg.AIFallbackProvider = "deepseek"
	chain, ok := New(cfg).(*chainProvider)
	if !ok {
		t.Fatalf("New returned %T", New(cfg))
	}
	if chain.Name() != "evren+deepseek" {
		t.Fatalf("name = %q", chain.Name())
	}
}

func TestNewSameProviderNoChain(t *testing.T) {
	cfg := testConfig()
	cfg.AIFallbackProvider = "EVREN"
	if _, ok := New(cfg).(*chainProvider); ok {
		t.Fatal("same provider must not create a chain")
	}
}
