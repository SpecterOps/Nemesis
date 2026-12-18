package config

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestLoadDefaults(t *testing.T) {
	// Clear any env vars that might affect defaults
	envVars := []string{
		"EXTRACT_ARCHIVES", "EXTRACT_MAX_TOTAL_SIZE_MB",
		"EXTRACT_MAX_FILE_SIZE_MB", "EXTRACT_MAX_DEPTH",
		"MAX_FILE_SIZE_MB", "SNIPPET_LENGTH",
		"ENABLE_VALIDATION", "VALIDATION_WORKERS",
		"DISABLED_RULES",
	}
	for _, v := range envVars {
		os.Unsetenv(v)
	}

	cfg := Load()

	if cfg.ExtractArchives != false {
		t.Errorf("ExtractArchives default = %v, want false", cfg.ExtractArchives)
	}
	if cfg.ExtractMaxTotalSizeMB != 1000 {
		t.Errorf("ExtractMaxTotalSizeMB default = %d, want 1000", cfg.ExtractMaxTotalSizeMB)
	}
	if cfg.ExtractMaxFileSizeMB != 10 {
		t.Errorf("ExtractMaxFileSizeMB default = %d, want 10", cfg.ExtractMaxFileSizeMB)
	}
	if cfg.ExtractMaxDepth != 5 {
		t.Errorf("ExtractMaxDepth default = %d, want 5", cfg.ExtractMaxDepth)
	}
	if cfg.MaxFileSizeMB != 200 {
		t.Errorf("MaxFileSizeMB default = %d, want 200", cfg.MaxFileSizeMB)
	}
	if cfg.SnippetLength != 512 {
		t.Errorf("SnippetLength default = %d, want 512", cfg.SnippetLength)
	}
	if cfg.EnableValidation != false {
		t.Errorf("EnableValidation default = %v, want false", cfg.EnableValidation)
	}
	if cfg.ValidationWorkers != 4 {
		t.Errorf("ValidationWorkers default = %d, want 4", cfg.ValidationWorkers)
	}
	if cfg.DisabledRules != nil {
		t.Errorf("DisabledRules default = %v, want nil", cfg.DisabledRules)
	}
}

func TestLoadDisabledRules(t *testing.T) {
	tests := []struct {
		name   string
		envVal string
		want   []string
	}{
		{"empty env", "", nil},
		{"single value", "np.linkedin.3", []string{"np.linkedin.3"}},
		{"multiple values", "np.linkedin.3,np.generic.1", []string{"np.linkedin.3", "np.generic.1"}},
		{"with spaces", " np.linkedin.3 , np.generic.1 ", []string{"np.linkedin.3", "np.generic.1"}},
		{"trailing comma", "np.linkedin.3,", []string{"np.linkedin.3"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.envVal == "" {
				os.Unsetenv("DISABLED_RULES")
			} else {
				os.Setenv("DISABLED_RULES", tt.envVal)
				defer os.Unsetenv("DISABLED_RULES")
			}

			got := getEnvStringSlice("DISABLED_RULES")

			if tt.want == nil {
				if got != nil {
					t.Errorf("getEnvStringSlice() = %v, want nil", got)
				}
				return
			}

			if len(got) != len(tt.want) {
				t.Errorf("getEnvStringSlice() = %v, want %v", got, tt.want)
				return
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("getEnvStringSlice()[%d] = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestLoadNewEnvVars(t *testing.T) {
	os.Setenv("EXTRACT_ARCHIVES", "true")
	os.Setenv("EXTRACT_MAX_TOTAL_SIZE_MB", "500")
	os.Setenv("EXTRACT_MAX_FILE_SIZE_MB", "20")
	os.Setenv("EXTRACT_MAX_DEPTH", "3")
	defer func() {
		os.Unsetenv("EXTRACT_ARCHIVES")
		os.Unsetenv("EXTRACT_MAX_TOTAL_SIZE_MB")
		os.Unsetenv("EXTRACT_MAX_FILE_SIZE_MB")
		os.Unsetenv("EXTRACT_MAX_DEPTH")
	}()

	cfg := Load()

	if cfg.ExtractArchives != true {
		t.Errorf("ExtractArchives = %v, want true", cfg.ExtractArchives)
	}
	if cfg.ExtractMaxTotalSizeMB != 500 {
		t.Errorf("ExtractMaxTotalSizeMB = %d, want 500", cfg.ExtractMaxTotalSizeMB)
	}
	if cfg.ExtractMaxFileSizeMB != 20 {
		t.Errorf("ExtractMaxFileSizeMB = %d, want 20", cfg.ExtractMaxFileSizeMB)
	}
	if cfg.ExtractMaxDepth != 3 {
		t.Errorf("ExtractMaxDepth = %d, want 3", cfg.ExtractMaxDepth)
	}
}

func TestLoadValidationConfig(t *testing.T) {
	os.Setenv("ENABLE_VALIDATION", "true")
	os.Setenv("VALIDATION_WORKERS", "8")
	defer func() {
		os.Unsetenv("ENABLE_VALIDATION")
		os.Unsetenv("VALIDATION_WORKERS")
	}()

	cfg := Load()

	if cfg.EnableValidation != true {
		t.Errorf("EnableValidation = %v, want true", cfg.EnableValidation)
	}
	if cfg.ValidationWorkers != 8 {
		t.Errorf("ValidationWorkers = %d, want 8", cfg.ValidationWorkers)
	}
}

func TestLoadBulkDefaults(t *testing.T) {
	os.Unsetenv("BULK_MAX_MESSAGES")
	os.Unsetenv("BULK_MAX_AWAIT_DURATION_MS")

	cfg := Load()

	if cfg.BulkMaxMessages != 10 {
		t.Errorf("BulkMaxMessages default = %d, want 10", cfg.BulkMaxMessages)
	}
	if cfg.BulkMaxAwaitDurationMs != 1000 {
		t.Errorf("BulkMaxAwaitDurationMs default = %d, want 1000", cfg.BulkMaxAwaitDurationMs)
	}
}

func TestLoadBulkOverrides(t *testing.T) {
	os.Setenv("BULK_MAX_MESSAGES", "50")
	os.Setenv("BULK_MAX_AWAIT_DURATION_MS", "2000")
	defer func() {
		os.Unsetenv("BULK_MAX_MESSAGES")
		os.Unsetenv("BULK_MAX_AWAIT_DURATION_MS")
	}()

	cfg := Load()

	if cfg.BulkMaxMessages != 50 {
		t.Errorf("BulkMaxMessages = %d, want 50", cfg.BulkMaxMessages)
	}
	if cfg.BulkMaxAwaitDurationMs != 2000 {
		t.Errorf("BulkMaxAwaitDurationMs = %d, want 2000", cfg.BulkMaxAwaitDurationMs)
	}
}

func TestLoadBulkClampsToMin(t *testing.T) {
	os.Setenv("BULK_MAX_MESSAGES", "0")
	os.Setenv("BULK_MAX_AWAIT_DURATION_MS", "-5")
	defer func() {
		os.Unsetenv("BULK_MAX_MESSAGES")
		os.Unsetenv("BULK_MAX_AWAIT_DURATION_MS")
	}()

	cfg := Load()

	if cfg.BulkMaxMessages < 1 {
		t.Errorf("BulkMaxMessages = %d, want >= 1", cfg.BulkMaxMessages)
	}
	if cfg.BulkMaxAwaitDurationMs < 1 {
		t.Errorf("BulkMaxAwaitDurationMs = %d, want >= 1", cfg.BulkMaxAwaitDurationMs)
	}
}

func TestGetEnvBool(t *testing.T) {
	tests := []struct {
		name       string
		envVal     string
		defaultVal bool
		want       bool
	}{
		{"true string", "true", false, true},
		{"True string", "True", false, true},
		{"TRUE string", "TRUE", false, true},
		{"1 string", "1", false, true},
		{"yes string", "yes", false, true},
		{"false string", "false", true, false},
		{"empty uses default true", "", true, true},
		{"empty uses default false", "", false, false},
		{"random string is false", "random", true, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key := "TEST_BOOL_VAR"
			if tt.envVal == "" {
				os.Unsetenv(key)
			} else {
				os.Setenv(key, tt.envVal)
				defer os.Unsetenv(key)
			}

			got := getEnvBool(key, tt.defaultVal)
			if got != tt.want {
				t.Errorf("getEnvBool(%q, %v) with env=%q = %v, want %v",
					key, tt.defaultVal, tt.envVal, got, tt.want)
			}
		})
	}
}

func recordEnv() (map[string]string, func(string, string) error) {
	got := map[string]string{}
	return got, func(k, v string) error { got[k] = v; return nil }
}

func TestApplyValidationProxySetsProxyVariables(t *testing.T) {
	cfg := &Config{
		EnableValidation:   true,
		ValidationProxyURL: "http://titus:s3cret@egress-proxy:3128",
		ValidationNoProxy:  "seaweedfs, ",
	}
	got, setenv := recordEnv()
	applied, err := ApplyValidationProxy(cfg, setenv)
	if err != nil || !applied {
		t.Fatalf("ApplyValidationProxy = %v, %v; want true, nil", applied, err)
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if got[k] != cfg.ValidationProxyURL {
			t.Errorf("%s = %q, want the proxy URL", k, got[k])
		}
	}
	for _, k := range []string{"NO_PROXY", "no_proxy"} {
		if got[k] != "localhost,127.0.0.1,::1,seaweedfs" {
			t.Errorf("%s = %q", k, got[k])
		}
	}
}

func TestApplyValidationProxyDoesNothingWithoutValidationOrURL(t *testing.T) {
	for _, cfg := range []*Config{
		{EnableValidation: false, ValidationProxyURL: "http://titus:x@egress-proxy:3128"},
		{EnableValidation: true, ValidationProxyURL: ""},
	} {
		got, setenv := recordEnv()
		applied, err := ApplyValidationProxy(cfg, setenv)
		if err != nil || applied || len(got) != 0 {
			t.Errorf("cfg %+v: applied=%v err=%v env=%v; want nothing set", cfg.EnableValidation, applied, err, got)
		}
	}
}

func TestApplyValidationProxyRejectsInvalidURLWithoutLeakingIt(t *testing.T) {
	for _, bad := range []string{"egress-proxy:3128", "socks5://titus:pw@egress-proxy:1080", "http://", "://titus:pw@x"} {
		got, setenv := recordEnv()
		applied, err := ApplyValidationProxy(&Config{EnableValidation: true, ValidationProxyURL: bad}, setenv)
		if err == nil || applied || len(got) != 0 {
			t.Errorf("%q: applied=%v err=%v env=%v; want an error and nothing set", bad, applied, err, got)
			continue
		}
		if strings.Contains(err.Error(), "pw") {
			t.Errorf("%q: error leaks the URL: %v", bad, err)
		}
	}
}

func TestApplyValidationProxyReportsSetenvFailure(t *testing.T) {
	cfg := &Config{EnableValidation: true, ValidationProxyURL: "http://titus:x@egress-proxy:3128"}
	applied, err := ApplyValidationProxy(cfg, func(string, string) error { return errors.New("boom") })
	if err == nil || applied {
		t.Fatalf("applied=%v err=%v; want an error", applied, err)
	}
}

func TestLoadReadsValidationProxy(t *testing.T) {
	t.Setenv("VALIDATION_PROXY_URL", "http://titus:x@egress-proxy:3128")
	t.Setenv("VALIDATION_NO_PROXY", "seaweedfs")
	cfg := Load()
	if cfg.ValidationProxyURL != "http://titus:x@egress-proxy:3128" || cfg.ValidationNoProxy != "seaweedfs" {
		t.Errorf("got %q, %q", cfg.ValidationProxyURL, cfg.ValidationNoProxy)
	}
}

func TestLoad_StorageRegionAndProxy(t *testing.T) {
	t.Setenv("S3_REGION", "")
	t.Setenv("S3_PROXY_URL", "")
	cfg := Load()
	if cfg.S3Region != "us-east-1" || cfg.S3ProxyURL != "" {
		t.Fatalf("defaults: region %q proxy %q", cfg.S3Region, cfg.S3ProxyURL)
	}
	t.Setenv("S3_REGION", "eu-west-1")
	t.Setenv("S3_PROXY_URL", "http://storage:pw@egress-proxy:3129")
	cfg = Load()
	if cfg.S3Region != "eu-west-1" || cfg.S3ProxyURL != "http://storage:pw@egress-proxy:3129" {
		t.Fatalf("from the environment: region %q proxy %q", cfg.S3Region, cfg.S3ProxyURL)
	}
}

func TestLoad_S3Auth(t *testing.T) {
	tests := []struct{ env, want string }{
		{"", S3AuthStatic},
		{"static", S3AuthStatic},
		{"iam", S3AuthIAM},
		{"bogus", "bogus"}, // kept as given: Validate refuses it
	}
	for _, tt := range tests {
		t.Setenv("S3_AUTH", tt.env)
		if got := Load().S3Auth; got != tt.want {
			t.Errorf("S3_AUTH=%q: S3Auth = %q, want %q", tt.env, got, tt.want)
		}
	}
	t.Setenv("AWS_WEB_IDENTITY_TOKEN_FILE", "/var/run/secrets/eks.amazonaws.com/serviceaccount/token")
	t.Setenv("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/titus")
	t.Setenv("AWS_REGION", "eu-west-1")
	cfg := Load()
	if cfg.AWSWebIdentityTokenFile != "/var/run/secrets/eks.amazonaws.com/serviceaccount/token" ||
		cfg.AWSRoleARN != "arn:aws:iam::123456789012:role/titus" || cfg.AWSRegion != "eu-west-1" {
		t.Errorf("web identity settings = %q %q %q", cfg.AWSWebIdentityTokenFile, cfg.AWSRoleARN, cfg.AWSRegion)
	}
}

func TestValidate_S3Auth(t *testing.T) {
	static := Config{S3Auth: S3AuthStatic, S3AccessKey: "access", S3SecretKey: "secret"}
	iam := Config{S3Auth: S3AuthIAM, AWSWebIdentityTokenFile: "/token", AWSRoleARN: "arn:aws:iam::1:role/r", AWSRegion: "us-east-1"}
	with := func(c Config, edit func(*Config)) Config { edit(&c); return c }
	tests := []struct {
		name    string
		cfg     Config
		wantErr string // empty: valid
	}{
		{"static", static, ""},
		{"static without access key", with(static, func(c *Config) { c.S3AccessKey = "" }), "S3_ACCESS_KEY"},
		{"static without secret key", with(static, func(c *Config) { c.S3SecretKey = "" }), "S3_SECRET_KEY"},
		{"static without keys", with(static, func(c *Config) { c.S3AccessKey, c.S3SecretKey = "", "" }), "S3_ACCESS_KEY"},
		{"iam without keys", iam, ""},
		{"iam without token file", with(iam, func(c *Config) { c.AWSWebIdentityTokenFile = "" }), "AWS_WEB_IDENTITY_TOKEN_FILE"},
		{"iam without role", with(iam, func(c *Config) { c.AWSRoleARN = "" }), "AWS_ROLE_ARN"},
		{"iam without region", with(iam, func(c *Config) { c.AWSRegion = "" }), "AWS_REGION"},
		{"invalid", with(static, func(c *Config) { c.S3Auth = "irsa" }), "S3_AUTH"},
		{"case matters", with(iam, func(c *Config) { c.S3Auth = "IAM" }), "S3_AUTH"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want one naming %s", err, tt.wantErr)
			}
		})
	}
}
