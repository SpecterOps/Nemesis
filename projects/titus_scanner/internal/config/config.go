package config

import (
	"errors"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Config holds all configuration values for the titus-scanner service.
// Values are loaded from environment variables with sensible defaults.
type Config struct {
	// Dapr pub/sub configuration
	PubsubName  string
	InputTopic  string
	OutputTopic string

	// Scanner configuration
	MaxConcurrentFiles    int
	MaxFileSizeMB         int
	MaxMatchesPerFile     int
	ExtractArchives       bool
	ExtractMaxTotalSizeMB int
	ExtractMaxFileSizeMB  int
	ExtractMaxDepth       int
	SnippetLength         int
	EnableValidation      bool
	ValidationWorkers     int
	// Egress proxy for secret validation (http://user:password@host:port) and the hosts it must not be used for
	ValidationProxyURL string
	ValidationNoProxy  string
	DisabledRules      []string
	CustomRulesDir     string

	// S3-compatible storage configuration
	S3Endpoint string
	S3Bucket   string
	// S3Auth is how the service signs S3 requests: S3AuthStatic (S3_ACCESS_KEY / S3_SECRET_KEY) or S3AuthIAM
	// (an IAM role assumed with the pod's web identity token: EKS IRSA)
	S3Auth      string
	S3AccessKey string
	S3SecretKey string
	S3Region    string
	// Set by EKS for IRSA; read only when S3Auth is S3AuthIAM. AWSRegion picks the regional STS endpoint.
	AWSWebIdentityTokenFile string
	AWSRoleARN              string
	AWSRegion               string
	// Set by the start scripts for an external store (the egress proxy's storage listener); empty for SeaweedFS
	S3ProxyURL string

	// Bulk subscribe configuration
	BulkMaxMessages        int
	BulkMaxAwaitDurationMs int

	// Server configuration
	AppPort  string
	LogLevel string

	// Dapr HTTP port (for publishing events)
	DaprHTTPPort string
	// Dapr API token: the sidecar refuses API calls without it (sent as the dapr-api-token header)
	DaprAPIToken string
}

// Load reads configuration from environment variables, applying defaults
// where values are not set.
func Load() *Config {
	return &Config{
		PubsubName:              getEnv("PUBSUB_NAME", "titus"),
		InputTopic:              getEnv("INPUT_TOPIC", "titus_input"),
		OutputTopic:             getEnv("OUTPUT_TOPIC", "titus_output"),
		MaxConcurrentFiles:      getEnvInt("MAX_CONCURRENT_FILES", 2),
		MaxFileSizeMB:           getEnvInt("MAX_FILE_SIZE_MB", 200),
		MaxMatchesPerFile:       getEnvInt("MAX_MATCHES_PER_FILE", 500),
		ExtractArchives:         getEnvBool("EXTRACT_ARCHIVES", false),
		ExtractMaxTotalSizeMB:   getEnvInt("EXTRACT_MAX_TOTAL_SIZE_MB", 1000),
		ExtractMaxFileSizeMB:    getEnvInt("EXTRACT_MAX_FILE_SIZE_MB", 10),
		ExtractMaxDepth:         getEnvInt("EXTRACT_MAX_DEPTH", 5),
		SnippetLength:           getEnvInt("SNIPPET_LENGTH", 512),
		EnableValidation:        getEnvBool("ENABLE_VALIDATION", false),
		ValidationWorkers:       getEnvInt("VALIDATION_WORKERS", 4),
		ValidationProxyURL:      getEnv("VALIDATION_PROXY_URL", ""),
		ValidationNoProxy:       getEnv("VALIDATION_NO_PROXY", ""),
		DisabledRules:           getEnvStringSlice("DISABLED_RULES"),
		CustomRulesDir:          getEnv("CUSTOM_RULES_DIR", "/opt/titus"),
		BulkMaxMessages:         max(1, getEnvInt("BULK_MAX_MESSAGES", 10)),
		BulkMaxAwaitDurationMs:  max(1, getEnvInt("BULK_MAX_AWAIT_DURATION_MS", 1000)),
		S3Endpoint:              getEnv("S3_ENDPOINT", "http://seaweedfs:8333"),
		S3Bucket:                getEnv("S3_BUCKET", "files"),
		S3Auth:                  getEnv("S3_AUTH", S3AuthStatic),
		S3AccessKey:             getEnv("S3_ACCESS_KEY", ""),
		S3SecretKey:             getEnv("S3_SECRET_KEY", ""),
		S3Region:                getEnv("S3_REGION", "us-east-1"),
		S3ProxyURL:              getEnv("S3_PROXY_URL", ""),
		AWSWebIdentityTokenFile: getEnv("AWS_WEB_IDENTITY_TOKEN_FILE", ""),
		AWSRoleARN:              getEnv("AWS_ROLE_ARN", ""),
		AWSRegion:               getEnv("AWS_REGION", ""),
		AppPort:                 getEnv("APP_PORT", "8080"),
		LogLevel:                getEnv("LOG_LEVEL", "info"),
		DaprHTTPPort:            getEnv("DAPR_HTTP_PORT", "3500"),
		DaprAPIToken:            getEnv("DAPR_API_TOKEN", ""),
	}
}

// S3_AUTH values
const (
	S3AuthStatic = "static"
	S3AuthIAM    = "iam"
)

// Validate reports the first setting the service cannot start with. Its message names the environment variable and
// never holds a value, so it is safe to log.
func (c *Config) Validate() error {
	switch c.S3Auth {
	case S3AuthStatic:
		if c.S3AccessKey == "" || c.S3SecretKey == "" {
			return errors.New("S3_AUTH=static needs S3_ACCESS_KEY and S3_SECRET_KEY")
		}
	case S3AuthIAM:
		for _, v := range []struct{ name, value string }{
			{"AWS_WEB_IDENTITY_TOKEN_FILE", c.AWSWebIdentityTokenFile},
			{"AWS_ROLE_ARN", c.AWSRoleARN},
			{"AWS_REGION", c.AWSRegion},
		} {
			if v.value == "" {
				return errors.New("S3_AUTH=iam needs " + v.name + " (set for the pod by its IAM role for service accounts)")
			}
		}
	default:
		return errors.New("S3_AUTH must be static or iam")
	}
	return nil
}

// getEnv returns the value of the environment variable named by key,
// or defaultVal if the variable is not set or is empty.
func getEnv(key, defaultVal string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultVal
}

// getEnvInt returns the integer value of the environment variable named by key,
// or defaultVal if the variable is not set, empty, or not a valid integer.
func getEnvInt(key string, defaultVal int) int {
	val := os.Getenv(key)
	if val == "" {
		return defaultVal
	}
	n, err := strconv.Atoi(val)
	if err != nil {
		return defaultVal
	}
	return n
}

// getEnvStringSlice returns a slice of strings from a comma-separated environment
// variable. Returns nil if the variable is not set or empty.
func getEnvStringSlice(key string) []string {
	val := os.Getenv(key)
	if val == "" {
		return nil
	}
	parts := strings.Split(val, ",")
	var result []string
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

// getEnvBool returns the boolean value of the environment variable named by key,
// or defaultVal if the variable is not set or empty.
// Truthy values: "true", "1", "yes" (case-insensitive).
// All other non-empty values are treated as false.
func getEnvBool(key string, defaultVal bool) bool {
	val := os.Getenv(key)
	if val == "" {
		return defaultVal
	}
	switch val {
	case "true", "True", "TRUE", "1", "yes", "Yes", "YES":
		return true
	default:
		return false
	}
}

// Never sent through the proxy: the Dapr sidecar (Go never proxies loopback anyway) and anything listed in
// VALIDATION_NO_PROXY (the S3 endpoint and other Nemesis services)
const alwaysNoProxy = "localhost,127.0.0.1,::1"

// ApplyValidationProxy sends the outbound HTTP(S) requests of secret validation through the Nemesis egress proxy:
// the container has no direct internet access. It sets the standard proxy environment variables, which Go's
// http.ProxyFromEnvironment (the default transport, and the AWS/GCP/Azure SDK clients the validators use) reads
// on first use, so it must run before any HTTP client is used. Nothing is set when validation is off or no proxy
// is configured. Returns whether the proxy was applied. The error never contains the URL (it holds a password).
func ApplyValidationProxy(cfg *Config, setenv func(key, value string) error) (bool, error) {
	if !cfg.EnableValidation || cfg.ValidationProxyURL == "" {
		return false, nil
	}
	u, err := url.Parse(cfg.ValidationProxyURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false, errors.New("VALIDATION_PROXY_URL must be an http(s)://[user:password@]host:port URL")
	}
	noProxy := alwaysNoProxy
	if extra := strings.Trim(strings.TrimSpace(cfg.ValidationNoProxy), ","); extra != "" {
		noProxy += "," + extra
	}
	values := map[string]string{
		"HTTPS_PROXY": cfg.ValidationProxyURL, "https_proxy": cfg.ValidationProxyURL,
		"HTTP_PROXY": cfg.ValidationProxyURL, "http_proxy": cfg.ValidationProxyURL,
		"NO_PROXY": noProxy, "no_proxy": noProxy,
	}
	for key, value := range values {
		if err := setenv(key, value); err != nil {
			return false, errors.New("could not set " + key)
		}
	}
	return true, nil
}
