package config

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds all application configuration loaded from environment variables.
type Config struct {
	// Server
	Port     string
	LogLevel string

	// Security
	APIKey             string
	RateLimitRPS       float64
	RateLimitBurst     int
	CORSAllowedOrigins []string
	MaxRequestBytes    int64
	SSRFProtection     bool

	// AI provider (any OpenAI-compatible endpoint)
	AIProvider         string
	AIBaseURL          string
	AIAPIKey           string
	AIModel            string
	AITimeout          time.Duration
	AIMaxTokens        int
	AIJSONMode         string
	AIThinking         string
	AIFallbackProvider string
	AIFallbackBaseURL  string
	AIFallbackAPIKey   string
	AIFallbackModel    string
	AIAllowInsecure    bool

	// HTTP Fetcher
	FetchTimeout time.Duration
	MaxBodySize  int64
	UserAgent    string

	// Reverse IP Lookup
	ViewDNSAPIKey       string
	HackerTargetBaseURL string

	// Sweep mode
	MaxSiblingScans  int
	SweepConcurrency int
}

// Load reads configuration from environment variables with sensible defaults.
func Load() *Config {
	provider := strings.ToLower(getEnv("AI_PROVIDER", "deepseek"))
	preset, known := LookupPreset(provider)
	if !known {
		preset = Preset{Name: provider, MaxTokens: 1024}
	}

	baseURL := getEnv("AI_BASE_URL", "")
	apiKey := getEnv("AI_API_KEY", "")
	model := getEnv("AI_MODEL", "")

	// The legacy DeepSeek variables are honored only for the deepseek preset.
	// This prevents a stale DEEPSEEK_API_KEY from leaking into EVREN or another
	// provider when AI_PROVIDER changes.
	if provider == "deepseek" {
		if baseURL == "" {
			baseURL = os.Getenv("DEEPSEEK_BASE_URL")
		}
		if apiKey == "" {
			apiKey = os.Getenv("DEEPSEEK_API_KEY")
		}
		if model == "" {
			model = os.Getenv("DEEPSEEK_MODEL")
		}
	}
	if baseURL == "" {
		baseURL = preset.BaseURL
	}
	if model == "" {
		model = preset.Model
	}

	jsonMode := strings.ToLower(getEnv("AI_JSON_MODE", "auto"))
	switch jsonMode {
	case "auto", "on", "off":
	default:
		jsonMode = "auto"
	}

	thinking := strings.ToLower(getEnv("AI_THINKING", "off"))
	switch thinking {
	case "auto", "on", "off":
	default:
		thinking = "off"
	}

	maxTokens := preset.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 1024
	}
	maxTokens = getEnvInt("AI_MAX_TOKENS", maxTokens)

	timeout := time.Duration(getEnvInt("AI_TIMEOUT_SEC", 60)) * time.Second
	if timeout <= 0 {
		timeout = 60 * time.Second
	}

	fallbackProvider := strings.ToLower(getEnv("AI_FALLBACK_PROVIDER", ""))
	fallbackPreset := Preset{}
	if fallbackProvider != "" {
		fallbackPreset, _ = LookupPreset(fallbackProvider)
	}
	fallbackBaseURL := getEnv("AI_FALLBACK_BASE_URL", "")
	if fallbackBaseURL == "" {
		fallbackBaseURL = fallbackPreset.BaseURL
	}
	fallbackModel := getEnv("AI_FALLBACK_MODEL", "")
	if fallbackModel == "" {
		fallbackModel = fallbackPreset.Model
	}

	return &Config{
		Port:     getEnv("PORT", "8080"),
		LogLevel: getEnv("LOG_LEVEL", "info"),

		APIKey:             getEnv("API_KEY", ""),
		RateLimitRPS:       getEnvFloat("RATE_LIMIT_RPS", 10),
		RateLimitBurst:     getEnvInt("RATE_LIMIT_BURST", 20),
		CORSAllowedOrigins: splitList(getEnv("CORS_ALLOWED_ORIGINS", "")),
		MaxRequestBytes:    int64(getEnvInt("MAX_REQUEST_BYTES", 1<<20)),
		SSRFProtection:     getEnvBool("SSRF_PROTECTION", true),

		AIProvider:         provider,
		AIBaseURL:          baseURL,
		AIAPIKey:           apiKey,
		AIModel:            model,
		AITimeout:          timeout,
		AIMaxTokens:        maxTokens,
		AIJSONMode:         jsonMode,
		AIThinking:         thinking,
		AIFallbackProvider: fallbackProvider,
		AIFallbackBaseURL:  fallbackBaseURL,
		AIFallbackAPIKey:   getEnv("AI_FALLBACK_API_KEY", ""),
		AIFallbackModel:    fallbackModel,
		AIAllowInsecure:    getEnvBool("AI_ALLOW_INSECURE_BASE_URL", false),

		FetchTimeout: time.Duration(getEnvInt("FETCH_TIMEOUT_SEC", 15)) * time.Second,
		MaxBodySize:  int64(getEnvInt("MAX_BODY_SIZE_MB", 5)) * 1024 * 1024,
		UserAgent:    getEnv("USER_AGENT", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"),

		ViewDNSAPIKey:       getEnv("VIEWDNS_API_KEY", ""),
		HackerTargetBaseURL: getEnv("HACKERTARGET_BASE_URL", "https://api.hackertarget.com/reverseiplookup"),

		MaxSiblingScans:  getEnvInt("MAX_SIBLING_SCANS", 20),
		SweepConcurrency: getEnvInt("SWEEP_CONCURRENCY", 5),
	}
}

func getEnv(key, defaultVal string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return defaultVal
}

func getEnvInt(key string, defaultVal int) int {
	if v := os.Getenv(key); v != "" {
		if i, err := strconv.Atoi(v); err == nil {
			return i
		}
	}
	return defaultVal
}

func getEnvBool(key string, defaultVal bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return defaultVal
}

func getEnvFloat(key string, defaultVal float64) float64 {
	if v := os.Getenv(key); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return defaultVal
}

func splitList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
