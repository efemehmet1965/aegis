package ai

import (
	"context"

	"aegis-phishing/internal/model"
)

// AIProvider defines the interface for threat analysis backends.
// Implementations are OpenAI-compatible HTTP providers (DeepSeek, EVREN,
// OpenAI, Ollama, OpenRouter, or a custom gateway).
type AIProvider interface {
	// Analyze performs threat classification on the given URL and its extracted features.
	Analyze(ctx context.Context, url string, features *model.PageFeatures) (*model.AIAnalysis, error)

	// Name returns the provider identifier.
	Name() string
}
