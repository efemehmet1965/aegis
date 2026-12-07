package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"aegis-phishing/config"
	"aegis-phishing/internal/ai"
	"aegis-phishing/internal/analyzer"
	"aegis-phishing/internal/fetcher"
	"aegis-phishing/internal/handler"
	"aegis-phishing/internal/parser"
	"aegis-phishing/internal/security"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

func main() {
	cfg := config.Load()

	var logLevel slog.Level
	switch cfg.LogLevel {
	case "debug":
		logLevel = slog.LevelDebug
	case "warn":
		logLevel = slog.LevelWarn
	case "error":
		logLevel = slog.LevelError
	default:
		logLevel = slog.LevelInfo
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: logLevel}))
	slog.SetDefault(logger)

	slog.Info("starting aegis",
		"port", cfg.Port,
		"ai_provider", cfg.AIProvider,
		"model", cfg.AIModel,
		"log_level", cfg.LogLevel,
	)

	// Initialize dependencies
	fetcherSvc := fetcher.NewFetcher(cfg)
	reverseIP := fetcher.NewReverseIPFetcher(cfg)
	whoisSvc := fetcher.NewWhoisFetcher(cfg)
	htmlParser := parser.NewParser()
	preAnalyzer := analyzer.NewPreAnalyzer()
	aiProvider := ai.New(cfg)
	if cfg.APIKey == "" {
		slog.Warn("API_KEY is empty; /api/v1 endpoints are unauthenticated")
	}
	if !cfg.SSRFProtection {
		slog.Warn("SSRF protection is disabled; the fetcher can reach private networks")
	}

	// Router setup
	r := chi.NewRouter()

	r.Use(middleware.RequestID)
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(120 * time.Second))
	r.Use(security.Auth(cfg.APIKey))
	r.Use(security.RateLimit(cfg.RateLimitRPS, cfg.RateLimitBurst))
	r.Use(security.BodyLimit(cfg.MaxRequestBytes))
	r.Use(security.CORS(cfg.CORSAllowedOrigins))
	r.Use(security.Headers)

	// Handlers
	checkHandler := handler.NewCheckHandler(fetcherSvc, whoisSvc, htmlParser, preAnalyzer, aiProvider)
	sweepHandler := handler.NewSweepHandler(cfg, fetcherSvc, reverseIP, whoisSvc, htmlParser, preAnalyzer, aiProvider)
	healthHandler := handler.NewHealthHandler()

	// Routes
	r.Route("/api/v1", func(r chi.Router) {
		r.Get("/health", healthHandler.Handle)
		r.Post("/check", checkHandler.Handle)
		r.Post("/sweep", sweepHandler.StartSweep)
		r.Get("/sweep/{taskID}", sweepHandler.GetTaskStatus)
	})

	// HTTP server
	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           r,
		ReadTimeout:       15 * time.Second,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	// Graceful shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		slog.Info("server listening", "addr", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("server error", "error", err)
			os.Exit(1)
		}
	}()

	sig := <-quit
	slog.Info("shutdown signal received", "signal", sig.String())

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("server shutdown error", "error", err)
		os.Exit(1)
	}

	fmt.Println("\nAegis shut down gracefully.")
}
