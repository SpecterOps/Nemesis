package findings

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/specterops/nemesis/titus-scanner/internal/models"
)

const testProjectID = "0b9c1c7e-6a59-4c4b-9d4e-3a3f1d2b7c11"

var now = time.Unix(1_800_000_000, 0)

func b64url(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func jwt(payload string) string {
	return b64url(`{"alg":"HS256","typ":"JWT"}`) + "." + b64url(payload) + ".c2lnbmF0dXJl"
}

func strPtr(s string) *string { return &s }

func TestJWTExpired(t *testing.T) {
	cases := []struct {
		name    string
		token   string
		expired bool
		payload string
	}{
		{"future exp", jwt(`{"sub":"a","exp":1900000000}`), false, "{\n  \"sub\": \"a\",\n  \"exp\": 1900000000\n}"},
		{"past exp", jwt(`{"exp":1000000000,"sub":"a"}`), true, "{\n  \"exp\": 1000000000,\n  \"sub\": \"a\"\n}"},
		{"no exp never expires", jwt(`{"sub":"a"}`), false, "{\n  \"sub\": \"a\"\n}"},
		{"exp as string", jwt(`{"exp":" 1000000000 "}`), true, "{\n  \"exp\": \" 1000000000 \"\n}"},
		{"exp as float truncates", jwt(`{"exp":1900000000.9}`), false, "{\n  \"exp\": 1900000000.9\n}"},
		{"exp unparseable counts as expired", jwt(`{"exp":"soon"}`), true, "{\n  \"exp\": \"soon\"\n}"},
		{"exp null counts as expired", jwt(`{"exp":null}`), true, "{\n  \"exp\": null\n}"},
		{"huge exp", jwt(`{"exp":100000000000000000000000}`), false, "{\n  \"exp\": 100000000000000000000000\n}"},
		{"not three parts", "abc.def", false, "{}"},
		{"undecodable payload", "a.!!!!.c", true, "{}"},
		{"payload not JSON", b64url("x") + "." + b64url("not json") + ".s", true, "{}"},
		{"payload is a list", jwt(`[1,2]`), false, "[\n  1,\n  2\n]"},
		{"payload is a number", jwt(`5`), true, "5"},
		{"nested and unicode", jwt(`{"n":{"a":[],"b":{}},"u":"é😀","f":1e20,"z":0.00001,"t":true}`), false,
			"{\n  \"n\": {\n    \"a\": [],\n    \"b\": {}\n  },\n  \"u\": \"\\u00e9\\ud83d\\ude00\",\n  \"f\": 1e+20,\n  \"z\": 1e-05,\n  \"t\": true\n}"},
		{"duplicate key keeps first position", jwt(`{"a":1,"b":2,"a":3}`), false, "{\n  \"a\": 3,\n  \"b\": 2\n}"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expired, payload := JWTExpired(tc.token, now)
			if expired != tc.expired {
				t.Errorf("expired = %v, want %v", expired, tc.expired)
			}
			if got := pyDumpsIndent2(payload); got != tc.payload {
				t.Errorf("payload =\n%s\nwant\n%s", got, tc.payload)
			}
		})
	}
}

func TestPyFloatRepr(t *testing.T) {
	cases := map[float64]string{1: "1.0", 0.1: "0.1", 1e16: "1e+16", 1234567890123456: "1234567890123456.0", 1e-4: "0.0001", 1e-5: "1e-05", -2.5: "-2.5"}
	for in, want := range cases {
		if got := pyFloatRepr(in); got != want {
			t.Errorf("pyFloatRepr(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestSeverity(t *testing.T) {
	v := func(s models.ValidationStatus) *models.ValidationInfo { return &models.ValidationInfo{Status: s} }
	cases := []struct {
		name string
		m    models.MatchInfo
		want int
	}{
		{"default", models.MatchInfo{RuleType: "secret", RuleName: "AWS API Credentials"}, 7},
		{"generic secret", models.MatchInfo{RuleType: "secret", RuleName: "Generic Secret"}, 4},
		{"generic name but not a secret rule", models.MatchInfo{RuleType: "pii", RuleName: "Generic Secret"}, 7},
		{"valid", models.MatchInfo{RuleType: "secret", RuleName: "AWS", ValidationResult: v(models.ValidationValid)}, 9},
		{"valid generic", models.MatchInfo{RuleType: "secret", RuleName: "generic secret", ValidationResult: v(models.ValidationValid)}, 7},
		{"invalid", models.MatchInfo{RuleType: "secret", RuleName: "AWS", ValidationResult: v(models.ValidationInvalid)}, 4},
		{"invalid generic floors at 2", models.MatchInfo{RuleType: "secret", RuleName: "Generic Secret", ValidationResult: v(models.ValidationInvalid)}, 2},
		{"undetermined", models.MatchInfo{RuleType: "secret", RuleName: "AWS", ValidationResult: v(models.ValidationUndetermined)}, 7},
	}
	for _, tc := range cases {
		if got := Severity(tc.m); got != tc.want {
			t.Errorf("%s: Severity = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestFormatCommitDate(t *testing.T) {
	t.Setenv("TZ", "UTC")
	time.Local = time.UTC
	cases := map[string]string{
		"1753487005 -0700":     "2025-07-25 23:43:25 -0700",
		" 1753487005+0200 ":    "2025-07-25 23:43:25 +0200",
		"not a date":           "not a date",
		"1753487005":           "1753487005",
		"99999999999999 +0000": "99999999999999 +0000",
	}
	for in, want := range cases {
		if got := FormatCommitDate(in); got != want {
			t.Errorf("FormatCommitDate(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSummarySections(t *testing.T) {
	time.Local = time.UTC
	m := models.MatchInfo{
		RuleName: "AWS API Credentials", RuleID: "np.aws.6", RuleType: "secret",
		MatchedContent: "AKIAXXXX", Snippet: "key = AKIAXXXX",
		Location: models.MatchLocation{Line: 3, Column: 7},
		FilePath: strPtr("inner/config.ini"),
		GitCommit: &models.GitCommitInfo{CommitID: "abc123", Author: "Dev", AuthorEmail: "dev@example.com",
			CommitDate: "1753487005 -0700", Message: strings.Repeat("é", 101)},
		ValidationResult: &models.ValidationInfo{Status: models.ValidationValid, Confidence: 0.855, Message: "key works",
			Details: map[string]string{"z": "last", "account": "1234"}},
	}
	want := "# AWS API Credentials\n\n### Metadata\n* **Finding ID**: FID\n* **Rule Type**: secret\n" +
		"* **Rule ID**: `np.aws.6`\n* **File Path**: `inner/config.ini`\n* **Git Commit**: `abc123`\n" +
		"* **Author**: Dev (dev@example.com)\n* **Commit Date**: 2025-07-25 23:43:25 -0700\n" +
		"* **Commit Message**: " + strings.Repeat("é", 100) + "...\n\n" +
		"### Detected Match\n\n**Location**: Line 3, Column 7\n\n**Match**:\n```\nAKIAXXXX\n```\n" +
		"**Context**:\n```\nkey = AKIAXXXX\n```\n\n### Validation Result\n\n* **Status**: CONFIRMED ACTIVE\n" +
		"* **Confidence**: 86%\n* **Message**: key works\n\n**Details**:\n\n  - account: 1234\n  - z: last\n"
	if got := Summary(m, "FID", now); got != want {
		t.Errorf("summary =\n%q\nwant\n%q", got, want)
	}

	// Minimal match: no optional sections
	minimal := models.MatchInfo{RuleName: "R", RuleType: "secret", MatchedContent: "m", Snippet: "s"}
	got := Summary(minimal, "FID", now)
	for _, absent := range []string{"Rule ID", "File Path", "Git Commit", "Validation Result", "JWT Analysis"} {
		if strings.Contains(got, absent) {
			t.Errorf("minimal summary contains %q:\n%s", absent, got)
		}
	}

	// JWT: analysis section with the decoded payload
	token := jwt(`{"sub":"svc","exp":1900000000}`)
	jwtMatch := models.MatchInfo{RuleName: "JSON Web Token (base64url-encoded)", RuleType: "secret", MatchedContent: " " + token + "\n", Snippet: token}
	got = Summary(jwtMatch, "FID", now)
	if !strings.HasSuffix(got, "\n### JWT Analysis\n\n**Expired**: False\n\n**Decoded Payload**:\n```\n{\n  \"sub\": \"svc\",\n  \"exp\": 1900000000\n}\n```\n") {
		t.Errorf("JWT summary missing analysis:\n%s", got)
	}
}

func TestBuild(t *testing.T) {
	live := jwt(`{"exp":1900000000}`)
	old := jwt(`{"exp":1000000000}`)
	matches := []models.MatchInfo{
		{RuleName: "AWS API Credentials", RuleType: "secret", MatchedContent: "AKIA"},
		{RuleName: "JSON Web Token (base64url-encoded)", RuleType: "secret", MatchedContent: live},
		{RuleName: "JSON Web Token (base64url-encoded)", RuleType: "secret", MatchedContent: old},
	}
	r := Build("11111111-1111-1111-1111-111111111111", testProjectID, "wf-1", matches, models.ScanStats{MatchesFound: 3}, now)
	if r.ModuleName != "titus" || r.ProjectID != testProjectID || r.WorkflowID != "wf-1" || len(r.Results.Matches) != 3 {
		t.Fatalf("unexpected result header: %+v", r)
	}
	if len(r.Findings) != 2 {
		t.Fatalf("got %d findings, want 2 (expired JWT skipped)", len(r.Findings))
	}
	f := r.Findings[0]
	if f.FindingName != "titus_secret" || f.Category != models.FindingCategoryCredential || f.Severity != 7 ||
		f.OriginType != models.FindingOriginEnrichmentModule || f.OriginName != "titus" || f.RawData.Match.MatchedContent != "AKIA" ||
		len(f.Data) != 1 || f.Data[0].Type != "finding_summary" || !strings.Contains(f.Data[0].Metadata.Summary, "* **Finding ID**: ") {
		t.Errorf("unexpected finding: %+v", f)
	}

	empty := Build("11111111-1111-1111-1111-111111111111", testProjectID, "wf-1", nil, models.ScanStats{}, now)
	data, _ := json.Marshal(empty)
	if !strings.Contains(string(data), `"matches":[]`) || !strings.Contains(string(data), `"findings":[]`) ||
		!strings.Contains(string(data), `"project_id":"`+testProjectID+`"`) {
		t.Errorf("empty result must carry empty arrays, not null: %s", data)
	}
}

// TestWriteContractFixture writes a result to the file-enrichment test fixtures, which a Python test validates
// against common.models.TitusEnrichmentResult (catches field/enum drift between the services).
func TestWriteContractFixture(t *testing.T) {
	time.Local = time.UTC
	path := os.Getenv("CONTRACT_FIXTURE_DIR")
	if path == "" {
		path = filepath.Join("..", "..", "..", "file_enrichment", "tests", "fixtures", "external_results")
	}
	matches := []models.MatchInfo{
		{RuleName: "AWS API Credentials", RuleID: "np.aws.6", RuleType: "secret", MatchedContent: "AKIAEXAMPLE",
			Snippet: "aws_access_key_id = AKIAEXAMPLE", Location: models.MatchLocation{Line: 2, Column: 21},
			FilePath: strPtr("config/aws.ini"),
			ValidationResult: &models.ValidationInfo{Status: models.ValidationInvalid, Confidence: 0.9, Message: "rejected",
				ValidatedAt: "2026-01-01T00:00:00Z", Details: map[string]string{"account": "unknown"}}},
		{RuleName: "Generic Password", RuleID: "np.generic.5", RuleType: "secret", MatchedContent: "hunter2",
			Snippet: `password = "hunter2"`, Location: models.MatchLocation{Line: 5, Column: 1},
			GitCommit: &models.GitCommitInfo{CommitID: "abc", Author: "Dev", AuthorEmail: "dev@example.com", CommitDate: "1753487005 -0700", Message: "add config"}},
	}
	r := Build("8c4ad9b5-3c1a-4c55-9f5e-1f8f2a6e0c11", "3f2a9c4e-1b7d-4e8a-9c6f-2d5b8a1e7c30", "file_enrichment.8c4ad9b5", matches, models.ScanStats{BlobsSeen: 1, BlobsScanned: 1, BytesSeen: 100, BytesScanned: 100, MatchesFound: 2}, now)
	for i := range r.Findings {
		r.Findings[i].Data[0].Metadata.Summary = Summary(r.Findings[i].RawData.Match, "00000000-0000-4000-8000-000000000000", now)
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "titus_result.json"), append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestDifferentialAgainstPython writes Summary/Severity/JWT results for the cases in $DIFF_CASES (a JSON array of
// MatchInfo) to $DIFF_OUT, to compare with the original Python implementation. Skipped unless both are set.
func TestDifferentialAgainstPython(t *testing.T) {
	in, out := os.Getenv("DIFF_CASES"), os.Getenv("DIFF_OUT")
	if in == "" || out == "" {
		t.Skip("DIFF_CASES/DIFF_OUT not set")
	}
	time.Local = time.UTC
	data, err := os.ReadFile(in)
	if err != nil {
		t.Fatal(err)
	}
	var matches []models.MatchInfo
	if err := json.Unmarshal(data, &matches); err != nil {
		t.Fatal(err)
	}
	type result struct {
		Summary  string `json:"summary"`
		Severity int    `json:"severity"`
		Finding  bool   `json:"finding"`
		// What each side receives: the match as the scanner marshals it (old path) and the built result (new path)
		MatchJSON  string `json:"match_json"`
		ResultJSON string `json:"result_json"`
	}
	results := []result{}
	stats := models.ScanStats{BlobsSeen: 1, BlobsScanned: 1, BytesSeen: 10, BytesScanned: 10, MatchesFound: 1}
	for _, m := range matches {
		r := Build("00000000-0000-0000-0000-000000000001", testProjectID, "wf", []models.MatchInfo{m}, stats, time.Now())
		matchJSON, _ := json.Marshal(m)
		resultJSON, _ := json.Marshal(r)
		results = append(results, result{
			Summary: Summary(m, "FID", time.Now()), Severity: Severity(m), Finding: len(r.Findings) == 1,
			MatchJSON: string(matchJSON), ResultJSON: string(resultJSON),
		})
	}
	encoded, _ := json.MarshalIndent(results, "", " ")
	if err := os.WriteFile(out, encoded, 0o644); err != nil {
		t.Fatal(err)
	}
}
