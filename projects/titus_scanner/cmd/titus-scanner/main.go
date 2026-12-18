package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/praetorian-inc/titus"
	"github.com/specterops/nemesis/titus-scanner/internal/config"
	"github.com/specterops/nemesis/titus-scanner/internal/handler"
	"github.com/specterops/nemesis/titus-scanner/internal/logsafe"
	"github.com/specterops/nemesis/titus-scanner/internal/models"
	"github.com/specterops/nemesis/titus-scanner/internal/objectkeys"
	"github.com/specterops/nemesis/titus-scanner/internal/rules"
	s3client "github.com/specterops/nemesis/titus-scanner/internal/s3client"
	"github.com/specterops/nemesis/titus-scanner/internal/scanner"
)

func main() {
	// Load configuration from environment variables
	cfg := config.Load()

	// Configure structured logging
	initLogging(cfg.LogLevel)
	// The message names the setting, never its value
	if err := cfg.Validate(); err != nil {
		slog.Error("Invalid configuration", "reason", err.Error())
		os.Exit(1)
	}

	// Secret validation reaches the internet only through the egress proxy; set it up before any HTTP client runs
	proxied, err := config.ApplyValidationProxy(cfg, os.Setenv)
	if err != nil {
		slog.Error("Invalid validation proxy configuration", "error_class", logsafe.ErrorClass(err))
		os.Exit(1)
	}
	if proxied {
		slog.Info("Secret validation uses the egress proxy")
	} else if cfg.EnableValidation {
		slog.Warn("Secret validation is enabled but VALIDATION_PROXY_URL is not set; validation requests go direct")
	}

	slog.Info("Starting titus-scanner service",
		"port", cfg.AppPort,
		"pubsub_name", cfg.PubsubName,
		"input_topic", cfg.InputTopic,
		"output_topic", cfg.OutputTopic,
		"max_concurrent_files", cfg.MaxConcurrentFiles,
		"max_matches_per_file", cfg.MaxMatchesPerFile,
		"custom_rules_dir", cfg.CustomRulesDir,
		"enable_validation", cfg.EnableValidation,
		"validation_workers", cfg.ValidationWorkers,
		"disabled_rules", cfg.DisabledRules,
		"bulk_max_messages", cfg.BulkMaxMessages,
		"bulk_max_await_duration_ms", cfg.BulkMaxAwaitDurationMs,
	)

	// Load all rules (builtin + custom, minus disabled)
	allRules, err := rules.LoadRules(cfg.CustomRulesDir, cfg.DisabledRules)
	if err != nil {
		slog.Error("Failed to load rules", "error_class", logsafe.ErrorClass(err))
		os.Exit(1)
	}
	ruleCount := len(allRules)
	slog.Info("Loaded rules", "count", ruleCount)

	// Create a pool of scanner instances — one per concurrent slot.
	// The Titus PortableRegexpMatcher is NOT safe for concurrent use,
	// so each goroutine must get its own scanner instance.
	// One validation engine for every scanner; nil when validation is off for the deployment. It runs only for the
	// messages of projects whose secret validation switch is on (their validate_secrets flag).
	var validationEngine scanner.MatchValidator
	if engine := rules.NewValidationEngine(rules.ValidationConfig{
		EnableValidation:  cfg.EnableValidation,
		ValidationWorkers: cfg.ValidationWorkers,
	}); engine != nil {
		validationEngine = engine
	}
	scannerOpts := scanner.Options{
		Validator:             validationEngine,
		SnippetLength:         cfg.SnippetLength,
		MaxFileSizeMB:         cfg.MaxFileSizeMB,
		MaxMatchesPerFile:     cfg.MaxMatchesPerFile,
		ExtractArchives:       cfg.ExtractArchives,
		ExtractMaxFileSizeMB:  cfg.ExtractMaxFileSizeMB,
		ExtractMaxTotalSizeMB: cfg.ExtractMaxTotalSizeMB,
		ExtractMaxDepth:       cfg.ExtractMaxDepth,
	}
	scannerPool, err := scanner.NewPool(cfg.MaxConcurrentFiles, scannerOpts, func() (*titus.Scanner, error) {
		return rules.CreateScanner(allRules)
	})
	if err != nil {
		slog.Error("Failed to create scanner pool", "error_class", logsafe.ErrorClass(err))
		os.Exit(1)
	}
	defer scannerPool.Close()
	slog.Info("Scanner pool initialized", "size", scannerPool.Size())

	// Initialize S3 storage client
	mc, err := s3client.New(s3client.Options{
		Endpoint:             cfg.S3Endpoint,
		Auth:                 cfg.S3Auth,
		AccessKey:            cfg.S3AccessKey,
		SecretKey:            cfg.S3SecretKey,
		WebIdentityTokenFile: cfg.AWSWebIdentityTokenFile,
		RoleARN:              cfg.AWSRoleARN,
		STSRegion:            cfg.AWSRegion,
		Bucket:               cfg.S3Bucket,
		Region:               cfg.S3Region,
		ProxyURL:             cfg.S3ProxyURL,
	})
	if err != nil {
		slog.Error("Failed to initialize S3 client", "error_class", logsafe.ErrorClass(err))
		os.Exit(1)
	}
	slog.Info("S3 client initialized", "endpoint", cfg.S3Endpoint, "bucket", cfg.S3Bucket,
		"via_proxy", cfg.S3ProxyURL != "", "auth", cfg.S3Auth)

	// Downloads left by a crash: every project's scratch directory goes
	if err := s3client.RemoveScratch(s3client.ScratchRoot); err != nil {
		slog.Warn("Could not clear the scratch directory", "error_class", logsafe.ErrorClass(err))
	}

	// Each project's objects are encrypted with its own key, which web-api hands out through Dapr
	keys := objectkeys.New(cfg.DaprHTTPPort, cfg.DaprAPIToken)

	// Create the HTTP handler
	h := handler.New(cfg, scannerPool, mc, keys)

	// Set up HTTP routes
	mux := http.NewServeMux()

	// Dapr subscription endpoint - tells Dapr which topics we subscribe to
	// with bulk subscribe enabled for batch processing.
	mux.HandleFunc("GET /dapr/subscribe", func(w http.ResponseWriter, r *http.Request) {
		subscriptions := []models.DaprBulkSubscription{
			{
				PubsubName: cfg.PubsubName,
				Topic:      cfg.InputTopic,
				Route:      "/" + cfg.InputTopic,
				BulkSubscribe: models.BulkSubscribeConfig{
					Enabled:            true,
					MaxMessagesCount:   cfg.BulkMaxMessages,
					MaxAwaitDurationMs: cfg.BulkMaxAwaitDurationMs,
				},
			},
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(subscriptions); err != nil {
			slog.Error("Failed to encode subscription response", "error_class", logsafe.ErrorClass(err))
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
	})

	// Bulk event handler endpoint - receives batched events from Dapr pub/sub
	mux.HandleFunc("POST /"+cfg.InputTopic, h.HandleBulkEvent)

	// Health check endpoint
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `{"status":"healthy","rules_loaded":%d}`, ruleCount)
	})

	// Create the HTTP server
	server := &http.Server{
		Addr:         ":" + cfg.AppPort,
		Handler:      mux,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 600 * time.Second, // Long timeout for large file scans
		IdleTimeout:  120 * time.Second,
	}

	// Start server in a goroutine
	go func() {
		slog.Info("HTTP server listening", "addr", server.Addr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("HTTP server error", "error_class", logsafe.ErrorClass(err))
			os.Exit(1)
		}
	}()

	// Wait for interrupt signal for graceful shutdown
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	sig := <-quit
	slog.Info("Received shutdown signal", "signal", sig)

	// Create a deadline for shutdown
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		slog.Error("Server forced to shutdown", "error_class", logsafe.ErrorClass(err))
		os.Exit(1)
	}

	slog.Info("Server shutdown complete")
}

// initLogging configures the global slog logger based on the log level string.
func initLogging(level string) {
	var logLevel slog.Level
	switch strings.ToLower(level) {
	case "debug":
		logLevel = slog.LevelDebug
	case "warn", "warning":
		logLevel = slog.LevelWarn
	case "error":
		logLevel = slog.LevelError
	default:
		logLevel = slog.LevelInfo
	}

	opts := &slog.HandlerOptions{
		Level: logLevel,
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, opts))
	slog.SetDefault(logger)
}
