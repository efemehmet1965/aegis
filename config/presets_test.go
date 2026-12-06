package config

import (
	"testing"
	"time"
)

func clearAIEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"AI_PROVIDER", "AI_BASE_URL", "AI_API_KEY", "AI_MODEL",
		"AI_TIMEOUT_SEC", "AI_MAX_TOKENS", "AI_JSON_MODE", "AI_THINKING",
		"AI_FALLBACK_PROVIDER", "AI_FALLBACK_BASE_URL",
		"AI_FALLBACK_API_KEY", "AI_FALLBACK_MODEL",
		"AI_ALLOW_INSECURE_BASE_URL",
		"DEEPSEEK_API_KEY", "DEEPSEEK_MODEL", "DEEPSEEK_BASE_URL",
	} {
		t.Setenv(k, "")
	}
}

func TestLoadDefaults(t *testing.T) {
	clearAIEnv(t)
	cfg := Load()
	if cfg.AIProvider != "deepseek" {
		t.Fatalf("provider = %q, want deepseek", cfg.AIProvider)
	}
	if cfg.AIBaseURL != "https://api.deepseek.com/v1" || cfg.AIModel != "deepseek-chat" {
		t.Fatalf("unexpected deepseek defaults: %q %q", cfg.AIBaseURL, cfg.AIModel)
	}
	if cfg.AITimeout != 60*time.Second || cfg.AIMaxTokens != 1024 {
		t.Fatalf("unexpected timeout/max tokens: %v %d", cfg.AITimeout, cfg.AIMaxTokens)
	}
	if cfg.AIJSONMode != "auto" || cfg.AIThinking != "off" || cfg.AIFallbackProvider != "" {
		t.Fatalf("unexpected json/thinking/fallback: %q %q %q", cfg.AIJSONMode, cfg.AIThinking, cfg.AIFallbackProvider)
	}
	if cfg.AIAllowInsecure {
		t.Fatal("insecure base URL must be off by default")
	}
}

func TestEvrenDefaults(t *testing.T) {
	clearAIEnv(t)
	t.Setenv("AI_PROVIDER", "evren")
	cfg := Load()
	if cfg.AIBaseURL != "https://evren-llmapi.ssyz.org.tr/v1" || cfg.AIModel != "deepseek-v4.1-flash" {
		t.Fatalf("unexpected evren defaults: %q %q", cfg.AIBaseURL, cfg.AIModel)
	}
	if cfg.AIMaxTokens != 4096 {
		t.Fatalf("evren max tokens = %d, want 4096", cfg.AIMaxTokens)
	}
}

func TestLegacyDeepSeekEnv(t *testing.T) {
	clearAIEnv(t)
	t.Setenv("DEEPSEEK_API_KEY", "legacy-key")
	t.Setenv("DEEPSEEK_MODEL", "deepseek-reasoner")
	cfg := Load()
	if cfg.AIAPIKey != "legacy-key" || cfg.AIModel != "deepseek-reasoner" {
		t.Fatalf("legacy env not honored: %q %q", cfg.AIAPIKey, cfg.AIModel)
	}
}

func TestAIPrefixWinsOverLegacy(t *testing.T) {
	clearAIEnv(t)
	t.Setenv("AI_API_KEY", "new-key")
	t.Setenv("DEEPSEEK_API_KEY", "legacy-key")
	cfg := Load()
	if cfg.AIAPIKey != "new-key" {
		t.Fatalf("AI_* should win, got %q", cfg.AIAPIKey)
	}
}

func TestEvrenDoesNotInheritDeepSeekKey(t *testing.T) {
	clearAIEnv(t)
	t.Setenv("AI_PROVIDER", "evren")
	t.Setenv("DEEPSEEK_API_KEY", "legacy-key")
	cfg := Load()
	if cfg.AIAPIKey != "" {
		t.Fatalf("evren must not inherit DEEPSEEK_API_KEY, got %q", cfg.AIAPIKey)
	}
}

func TestPresetLookup(t *testing.T) {
	p, ok := LookupPreset("evren")
	if !ok || p.BaseURL != "https://evren-llmapi.ssyz.org.tr/v1" || p.Model != "deepseek-v4.1-flash" {
		t.Fatalf("unexpected evren preset: %+v ok=%v", p, ok)
	}
	if !p.RequiresKey || !p.SupportsThinking || p.MaxTokens != 4096 {
		t.Fatalf("unexpected evren capabilities: %+v", p)
	}
	if _, ok := LookupPreset("does-not-exist"); ok {
		t.Fatal("unknown provider must not resolve")
	}
}

func TestAIThinkingValidation(t *testing.T) {
	clearAIEnv(t)
	t.Setenv("AI_THINKING", "bogus")
	cfg := Load()
	if cfg.AIThinking != "off" {
		t.Fatalf("invalid AI_THINKING = %q, want off", cfg.AIThinking)
	}
}

func TestFallbackResolution(t *testing.T) {
	clearAIEnv(t)
	t.Setenv("AI_PROVIDER", "evren")
	t.Setenv("AI_FALLBACK_PROVIDER", "deepseek")
	cfg := Load()
	if cfg.AIFallbackProvider != "deepseek" {
		t.Fatalf("fallback provider = %q", cfg.AIFallbackProvider)
	}
	if cfg.AIFallbackBaseURL != "https://api.deepseek.com/v1" || cfg.AIFallbackModel != "deepseek-chat" {
		t.Fatalf("unexpected fallback defaults: %q %q", cfg.AIFallbackBaseURL, cfg.AIFallbackModel)
	}
	if cfg.AIFallbackAPIKey != "" {
		t.Fatalf("fallback must not inherit the primary key, got %q", cfg.AIFallbackAPIKey)
	}
}

func TestAllowInsecureBool(t *testing.T) {
	clearAIEnv(t)
	t.Setenv("AI_ALLOW_INSECURE_BASE_URL", "true")
	cfg := Load()
	if !cfg.AIAllowInsecure {
		t.Fatal("AI_ALLOW_INSECURE_BASE_URL=true was not honored")
	}
}
