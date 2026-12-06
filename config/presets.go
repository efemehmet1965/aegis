package config

import "strings"

// Preset describes a known OpenAI-compatible AI provider. Presets only
// supply defaults; credentials always come from the environment.
type Preset struct {
	Name             string
	BaseURL          string
	Model            string
	MaxTokens        int
	RequiresKey      bool
	JSONMode         bool
	SupportsThinking bool
	DocsURL          string
}

var presets = map[string]Preset{
	"deepseek": {
		Name:        "deepseek",
		BaseURL:     "https://api.deepseek.com/v1",
		Model:       "deepseek-chat",
		MaxTokens:   1024,
		RequiresKey: true,
		DocsURL:     "https://platform.deepseek.com",
	},
	"openai": {
		Name:        "openai",
		BaseURL:     "https://api.openai.com/v1",
		MaxTokens:   1024,
		RequiresKey: true,
		JSONMode:    true,
		DocsURL:     "https://platform.openai.com",
	},
	"evren": {
		Name:             "evren",
		BaseURL:          "https://evren-llmapi.ssyz.org.tr/v1",
		Model:            "deepseek-v4.1-flash",
		MaxTokens:        4096,
		RequiresKey:      true,
		SupportsThinking: true,
		DocsURL:          "https://evren.ssyz.org.tr",
	},
	"ollama": {
		Name:      "ollama",
		BaseURL:   "http://localhost:11434/v1",
		MaxTokens: 1024,
		DocsURL:   "https://ollama.com",
	},
	"openrouter": {
		Name:        "openrouter",
		BaseURL:     "https://openrouter.ai/api/v1",
		MaxTokens:   1024,
		RequiresKey: true,
		DocsURL:     "https://openrouter.ai",
	},
	"custom": {
		Name:      "custom",
		MaxTokens: 1024,
	},
}

// LookupPreset returns the preset for name (case-insensitive). The second
// return value is false for unknown providers, which are treated as custom.
func LookupPreset(name string) (Preset, bool) {
	p, ok := presets[strings.ToLower(strings.TrimSpace(name))]
	return p, ok
}
