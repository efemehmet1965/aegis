package ai

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"aegis-phishing/internal/model"
)

// chainProvider tries the primary provider and falls back to a secondary one
// when the primary fails for a reason other than cancellation or deadline.
type chainProvider struct {
	primary  AIProvider
	fallback AIProvider
}

func (c *chainProvider) Analyze(ctx context.Context, url string, features *model.PageFeatures) (*model.AIAnalysis, error) {
	result, err := c.primary.Analyze(ctx, url, features)
	if err == nil {
		return result, nil
	}
	if c.fallback == nil {
		return nil, err
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return nil, err
	}

	slog.Warn("primary AI provider failed, trying fallback",
		"primary", c.primary.Name(),
		"fallback", c.fallback.Name(),
		"error", err,
	)

	result, fallbackErr := c.fallback.Analyze(ctx, url, features)
	if fallbackErr == nil {
		return result, nil
	}
	return nil, fmt.Errorf("primary: %v; fallback: %w", err, fallbackErr)
}

func (c *chainProvider) Name() string {
	if c.fallback == nil {
		return c.primary.Name()
	}
	return c.primary.Name() + "+" + c.fallback.Name()
}
