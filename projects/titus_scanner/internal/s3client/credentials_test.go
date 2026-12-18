package s3client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSTS answers AssumeRoleWithWebIdentity with credentials that expire after lifetime, numbering them per call
// (AKID1, AKID2, ...), and records the form of each call.
type fakeSTS struct {
	mu       sync.Mutex
	calls    []map[string]string
	lifetime time.Duration
	status   int
}

func (f *fakeSTS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.Method != http.MethodPost {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	call := map[string]string{"url_query": r.URL.RawQuery}
	for k := range r.PostForm {
		call[k] = r.PostForm.Get(k)
	}
	f.calls = append(f.calls, call)
	n := len(f.calls)
	f.mu.Unlock()
	if f.status != 0 {
		w.WriteHeader(f.status)
		_, _ = fmt.Fprint(w, `<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code>`+
			`<Message>Not authorized to perform sts:AssumeRoleWithWebIdentity</Message></Error><RequestId>r</RequestId></ErrorResponse>`)
		return
	}
	exp := time.Now().Add(f.lifetime).UTC().Format(time.RFC3339Nano)
	_, _ = fmt.Fprintf(w, `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">`+
		`<AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>AKID%d</AccessKeyId><SecretAccessKey>secret%d</SecretAccessKey>`+
		`<SessionToken>session%d</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleWithWebIdentityResult>`+
		`</AssumeRoleWithWebIdentityResponse>`, n, n, n, exp)
}

func (f *fakeSTS) recorded() []map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]string(nil), f.calls...)
}

// iamOptions: the web identity settings pointing at a fake STS, with the token file holding token.
func iamOptions(t *testing.T, sts string, token string) Options {
	t.Helper()
	// minio-go reads these too: keep the host's own settings out of the test
	for _, k := range []string{"AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME", "AWS_REGION",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI"} {
		t.Setenv(k, "")
	}
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	return Options{Auth: AuthIAM, WebIdentityTokenFile: tokenFile, RoleARN: "arn:aws:iam::123456789012:role/titus",
		STSRegion: "us-east-1", stsEndpoint: sts}
}

func TestNewCredentials_SelectsAndValidates(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token")
	iam := Options{Auth: AuthIAM, WebIdentityTokenFile: tokenFile, RoleARN: "arn:aws:iam::1:role/r", STSRegion: "us-east-1"}
	without := func(edit func(*Options)) Options { o := iam; edit(&o); return o }
	tests := []struct {
		name    string
		opts    Options
		wantErr string // empty: success
	}{
		{"empty auth is static", Options{AccessKey: "a", SecretKey: "b"}, ""},
		{"static", Options{Auth: AuthStatic, AccessKey: "a", SecretKey: "b"}, ""},
		{"static without keys", Options{Auth: AuthStatic}, "S3_ACCESS_KEY and S3_SECRET_KEY"},
		{"default without secret key", Options{AccessKey: "a"}, "S3_ACCESS_KEY and S3_SECRET_KEY"},
		{"static without access key", Options{Auth: AuthStatic, SecretKey: "b"}, "S3_ACCESS_KEY and S3_SECRET_KEY"},
		{"iam", iam, ""},
		{"iam needs no keys but ignores them", without(func(o *Options) { o.AccessKey = "a" }), ""},
		{"iam without token file", without(func(o *Options) { o.WebIdentityTokenFile = "" }), "AWS_WEB_IDENTITY_TOKEN_FILE"},
		{"iam without role", without(func(o *Options) { o.RoleARN = "" }), "AWS_ROLE_ARN"},
		{"iam without region", without(func(o *Options) { o.STSRegion = "" }), "AWS_REGION"},
		{"iam with a bad region", without(func(o *Options) { o.STSRegion = "evil.example/x" }), "AWS_REGION"},
		{"unknown auth", Options{Auth: "IAM", AccessKey: "a", SecretKey: "b"}, "S3_AUTH"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			creds, err := newCredentials(tt.opts)
			if tt.wantErr == "" {
				if err != nil || creds == nil {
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

// Static credentials are the keys given, with no session token.
func TestNewCredentials_StaticUsesTheKeys(t *testing.T) {
	creds, err := newCredentials(Options{Auth: AuthStatic, AccessKey: "access", SecretKey: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := creds.GetWithContext(nil)
	if err != nil || v.AccessKeyID != "access" || v.SecretAccessKey != "secret" || v.SessionToken != "" {
		t.Fatalf("value %+v, err %v", v, err)
	}
}

// New refuses a configuration without credentials instead of sending unsigned requests.
func TestNew_RejectsMissingCredentials(t *testing.T) {
	if _, err := New(Options{Endpoint: "http://seaweedfs:8333", Bucket: "files"}); err == nil {
		t.Fatal("New accepted empty keys")
	}
	if _, err := New(Options{Endpoint: "http://seaweedfs:8333", Bucket: "files", Auth: AuthIAM}); err == nil {
		t.Fatal("New accepted iam without its settings")
	}
}

func TestSTSEndpoint(t *testing.T) {
	tests := []struct{ region, want string }{
		{"us-east-1", "https://sts.us-east-1.amazonaws.com"},
		{"eu-central-2", "https://sts.eu-central-2.amazonaws.com"},
		{"us-gov-west-1", "https://sts.us-gov-west-1.amazonaws.com"},
		{"cn-north-1", "https://sts.cn-north-1.amazonaws.com.cn"},
		{"cn-northwest-1", "https://sts.cn-northwest-1.amazonaws.com.cn"},
		{"", ""},
		{"US-EAST-1", ""},
		{"us-east-1.evil.example", ""},
		{"us-east-1/x", ""},
	}
	for _, tt := range tests {
		got, err := stsEndpoint(tt.region)
		if got != tt.want || (err == nil) != (tt.want != "") {
			t.Errorf("stsEndpoint(%q) = %q, %v; want %q", tt.region, got, err, tt.want)
		}
	}
}

// The web identity provider goes to the regional STS endpoint directly, with the role, token file and a session name;
// its settings leave minio-go no path to the instance metadata service.
func TestWebIdentityProvider_IsDirectAndRegional(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://validation-proxy:3128")
	t.Setenv("HTTP_PROXY", "http://validation-proxy:3128")
	opts := iamOptions(t, "", "tok")
	opts.STSRegion = "eu-west-1"
	opts.ProxyURL = "http://storage:pw@egress-proxy:3129"
	p, err := webIdentityProvider(opts)
	if err != nil {
		t.Fatal(err)
	}
	if p.Endpoint != "https://sts.eu-west-1.amazonaws.com" {
		t.Errorf("endpoint = %q", p.Endpoint)
	}
	if p.EKSIdentity.TokenFile != opts.WebIdentityTokenFile || p.EKSIdentity.RoleARN != opts.RoleARN {
		t.Errorf("web identity = %+v", p.EKSIdentity)
	}
	if name := p.EKSIdentity.RoleSessionName; !strings.HasPrefix(name, "titus-scanner") || len(name) > 64 {
		t.Errorf("session name = %q", name)
	}
	tr, ok := p.Client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("STS transport is %T", p.Client.Transport)
	}
	if tr.Proxy != nil {
		t.Error("the STS transport has a proxy")
	}
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify {
		t.Errorf("STS TLS config = %+v, want verified TLS", tr.TLSClientConfig)
	}
	if p.Client.Timeout <= 0 {
		t.Error("the STS client has no timeout")
	}
}

func TestRoleSessionName(t *testing.T) {
	name := roleSessionName()
	if len(name) < 2 || len(name) > 64 || sessionNameJunk.MatchString(name) {
		t.Fatalf("session name %q is not a valid STS RoleSessionName", name)
	}
}

// Credentials refresh before they expire, and each refresh reads the token file again (kubelet rotates it).
func TestWebIdentity_RefreshRereadsTheTokenFile(t *testing.T) {
	sts := &fakeSTS{lifetime: 300 * time.Millisecond}
	srv := httptest.NewServer(sts)
	t.Cleanup(srv.Close)
	opts := iamOptions(t, srv.URL, "token-one")
	creds, err := newCredentials(opts)
	if err != nil {
		t.Fatal(err)
	}

	v, err := creds.GetWithContext(nil)
	if err != nil || v.AccessKeyID != "AKID1" || v.SessionToken != "session1" {
		t.Fatalf("first value %+v, err %v", v, err)
	}
	// Cached while valid
	if v, _ := creds.GetWithContext(nil); v.AccessKeyID != "AKID1" || len(sts.recorded()) != 1 {
		t.Fatalf("not cached: %+v, %d STS calls", v, len(sts.recorded()))
	}

	if err := os.WriteFile(opts.WebIdentityTokenFile, []byte("token-two"), 0o600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for !creds.IsExpired() {
		if time.Now().After(deadline) {
			t.Fatal("credentials never expired")
		}
		time.Sleep(20 * time.Millisecond)
	}
	v, err = creds.GetWithContext(nil)
	if err != nil || v.AccessKeyID != "AKID2" {
		t.Fatalf("refreshed value %+v, err %v", v, err)
	}

	calls := sts.recorded()
	if len(calls) != 2 {
		t.Fatalf("STS calls = %d, want 2", len(calls))
	}
	for i, want := range []string{"token-one", "token-two"} {
		c := calls[i]
		if c["WebIdentityToken"] != want {
			t.Errorf("call %d token = %q, want %q", i, c["WebIdentityToken"], want)
		}
		if c["Action"] != "AssumeRoleWithWebIdentity" || c["RoleArn"] != opts.RoleARN ||
			!strings.HasPrefix(c["RoleSessionName"], "titus-scanner") {
			t.Errorf("call %d form = %v", i, c)
		}
		if strings.Contains(c["url_query"], want) {
			t.Errorf("call %d put the token in the URL", i)
		}
	}
}

// A failed STS call or token read never puts the token into the error (errors may be logged).
func TestWebIdentity_ErrorsNeverHoldTheToken(t *testing.T) {
	const token = "eyJhbGciOiJSUzI1NiJ9.very-secret-token.sig"
	denied := httptest.NewServer(&fakeSTS{status: http.StatusForbidden})
	t.Cleanup(denied.Close)
	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close()

	for name, endpoint := range map[string]string{"denied": denied.URL, "unreachable": downURL} {
		t.Run(name, func(t *testing.T) {
			creds, err := newCredentials(iamOptions(t, endpoint, token))
			if err != nil {
				t.Fatal(err)
			}
			_, err = creds.GetWithContext(nil)
			if err == nil {
				t.Fatal("no error")
			}
			if strings.Contains(err.Error(), token) || strings.Contains(err.Error(), "very-secret") {
				t.Fatalf("the error holds the token: %v", err)
			}
		})
	}
	t.Run("token file gone", func(t *testing.T) {
		opts := iamOptions(t, denied.URL, token)
		_ = os.Remove(opts.WebIdentityTokenFile)
		creds, _ := newCredentials(opts)
		if _, err := creds.GetWithContext(nil); err == nil {
			t.Fatal("no error for a missing token file")
		}
	})
}

// With S3_AUTH=iam, storage requests go through the storage proxy signed with the assumed role's session
// credentials, while STS is called directly.
func TestDownload_IAMSignsWithSTSCredentialsAndCallsSTSDirectly(t *testing.T) {
	sts := &fakeSTS{lifetime: time.Hour}
	stsSrv := httptest.NewServer(sts)
	t.Cleanup(stsSrv.Close)

	var mu sync.Mutex
	var proxied []string
	var auth, sessionToken string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		proxied = append(proxied, r.URL.Host)
		auth, sessionToken = r.Header.Get("Authorization"), r.Header.Get("X-Amz-Security-Token")
		mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(proxy.Close)

	opts := iamOptions(t, stsSrv.URL, "tok")
	opts.Endpoint = "http://s3.corp.example:9000"
	opts.Bucket = "files"
	opts.Region = "us-east-1"
	opts.ProxyURL = proxy.URL
	c, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Download(context.Background(), testKey, "gone", 1<<20); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if n := len(sts.recorded()); n != 1 {
		t.Fatalf("STS calls = %d, want 1", n)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, host := range proxied {
		if host != "s3.corp.example:9000" {
			t.Errorf("the storage proxy got a request for %q", host)
		}
	}
	if len(proxied) == 0 || !strings.Contains(auth, "Credential=AKID1/") || sessionToken != "session1" {
		t.Fatalf("proxied %v, Authorization %q, session token %q", proxied, auth, sessionToken)
	}
}
