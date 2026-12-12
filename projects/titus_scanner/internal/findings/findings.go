// Package findings turns Titus matches into Nemesis findings: the finding summary markdown, severity, and the
// expired-JWT filter. The output is published as a models.TitusEnrichmentResult, which file-enrichment stores as is.
package findings

import (
	"encoding/base64"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/specterops/nemesis/titus-scanner/internal/models"
)

// FindingName is the finding name for a match of the given rule type ("titus_secret", ...).
func FindingName(m models.MatchInfo) string {
	return "titus_" + m.RuleType
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func isGenericSecret(m models.MatchInfo) bool {
	return m.RuleType == "secret" && strings.Contains(strings.ToLower(m.RuleName), "generic secret")
}

func isJWT(m models.MatchInfo) bool {
	return m.RuleType == "secret" && strings.Contains(strings.ToLower(m.RuleName), "json web token")
}

// Severity scores a match: 7 by default and 4 for a generic secret; a validated secret scores 9 (7 if generic) and
// one confirmed invalid loses 3 (at least 2).
func Severity(m models.MatchInfo) int {
	generic := isGenericSecret(m)
	severity := 7
	if generic {
		severity = 4
	}
	if vr := m.ValidationResult; vr != nil {
		switch vr.Status {
		case models.ValidationValid:
			severity = 9
			if generic {
				severity = 7
			}
		case models.ValidationInvalid:
			severity = max(severity-3, 2)
		}
	}
	return severity
}

// JWTExpired decodes a JWT's payload and reports whether its "exp" claim has passed (at `now`), with the decoded
// payload for the summary. Semantics follow the original Python implementation: a token that isn't three
// dot-separated parts is not expired (with an empty payload); a payload that can't be decoded counts as expired.
func JWTExpired(token string, now time.Time) (bool, jsonValue) {
	empty := &jsonObject{values: map[string]jsonValue{}}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false, empty
	}
	payloadB64 := parts[1]
	payloadB64 += strings.Repeat("=", (4-len(payloadB64)%4)%4)
	payloadB64 = strings.NewReplacer("-", "+", "_", "/").Replace(payloadB64)
	raw, err := decodeBase64Lenient(payloadB64)
	if err != nil || !utf8.Valid(raw) {
		return true, empty
	}
	payload, err := decodeOrdered(raw)
	if err != nil {
		return true, empty
	}

	var exp jsonValue
	switch p := payload.(type) {
	case *jsonObject:
		v, ok := p.get("exp")
		if !ok {
			return false, payload // no expiry: never expires
		}
		exp = v
	case string:
		if strings.Contains(p, "exp") {
			return true, payload // Python: "exp" in str is a substring test, then str["exp"] fails
		}
		return false, payload
	case []jsonValue:
		for _, item := range p {
			if s, ok := item.(string); ok && s == "exp" {
				return true, payload // list["exp"] fails
			}
		}
		return false, payload
	default:
		return true, payload // Python: `"exp" in <number/bool/None>` raises, which counts as expired
	}

	expiry, ok := pyInt(exp)
	if !ok {
		return true, payload
	}
	return big.NewInt(now.Unix()).Cmp(expiry) > 0, payload
}

// decodeBase64Lenient decodes standard base64 skipping characters outside the alphabet (like Python's b64decode).
func decodeBase64Lenient(s string) ([]byte, error) {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '+' || r == '/' || r == '=' {
			b.WriteRune(r)
		}
	}
	cleaned := b.String()
	if out, err := base64.StdEncoding.DecodeString(cleaned); err == nil {
		return out, nil
	}
	return base64.RawStdEncoding.DecodeString(strings.TrimRight(cleaned, "="))
}

// pyInt converts a JSON value like Python's int(): numbers truncate toward zero, decimal strings parse, booleans
// are 0/1; anything else fails.
func pyInt(v jsonValue) (*big.Int, bool) {
	switch t := v.(type) {
	case bool:
		if t {
			return big.NewInt(1), true
		}
		return big.NewInt(0), true
	case string:
		s := strings.ReplaceAll(strings.TrimSpace(t), "_", "")
		i, ok := new(big.Int).SetString(s, 10)
		return i, ok && s != ""
	case interface{ String() string }: // json.Number
		lit := t.String()
		if i, ok := new(big.Int).SetString(lit, 10); ok {
			return i, true
		}
		f, err := strconv.ParseFloat(lit, 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return nil, false
		}
		i, _ := big.NewFloat(math.Trunc(f)).Int(nil)
		return i, true
	}
	return nil, false
}

var commitDateRe = regexp.MustCompile(`^(\d+)\s*([-+]\d{4})$`)

// maxPythonTimestamp is the last second Python's datetime.fromtimestamp accepts (9999-12-31T23:59:59Z)
const maxPythonTimestamp = 253402300799

// FormatCommitDate turns a git date ("1753487005 -0700") into "2025-07-25 23:43:25 -0700" (the timestamp in this
// process's local zone, the offset as given); anything else is returned unchanged.
func FormatCommitDate(commitDate string) string {
	m := commitDateRe.FindStringSubmatch(strings.TrimSpace(commitDate))
	if m == nil {
		return commitDate
	}
	ts, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || ts > maxPythonTimestamp {
		return commitDate
	}
	return time.Unix(ts, 0).Local().Format("2006-01-02 15:04:05") + " " + m[2]
}

// truncateRunes returns the first n characters of s (code points, as Python slices strings).
func truncateRunes(s string, n int) (string, bool) {
	if utf8.RuneCountInString(s) <= n {
		return s, false
	}
	runes := []rune(s)
	return string(runes[:n]), true
}

// validationLabel is the label a validation status is shown with.
func validationLabel(status models.ValidationStatus) string {
	switch status {
	case models.ValidationValid:
		return "CONFIRMED ACTIVE"
	case models.ValidationInvalid:
		return "INACTIVE"
	default:
		return "UNVERIFIED"
	}
}

// Summary renders the markdown summary shown for a match's finding.
func Summary(m models.MatchInfo, findingID string, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", m.RuleName)
	b.WriteString("### Metadata\n")
	fmt.Fprintf(&b, "* **Finding ID**: %s\n", findingID)
	fmt.Fprintf(&b, "* **Rule Type**: %s\n", m.RuleType)
	if m.RuleID != "" {
		fmt.Fprintf(&b, "* **Rule ID**: `%s`\n", m.RuleID)
	}
	if m.FilePath != nil && *m.FilePath != "" {
		fmt.Fprintf(&b, "* **File Path**: `%s`\n", *m.FilePath)
	}
	if gc := m.GitCommit; gc != nil {
		fmt.Fprintf(&b, "* **Git Commit**: `%s`\n", gc.CommitID)
		fmt.Fprintf(&b, "* **Author**: %s (%s)\n", gc.Author, gc.AuthorEmail)
		fmt.Fprintf(&b, "* **Commit Date**: %s\n", FormatCommitDate(gc.CommitDate))
		msg, cut := truncateRunes(gc.Message, 100)
		if cut {
			msg += "..."
		}
		fmt.Fprintf(&b, "* **Commit Message**: %s\n", msg)
	}
	b.WriteString("\n")
	b.WriteString("### Detected Match\n\n")
	fmt.Fprintf(&b, "**Location**: Line %d, Column %d\n\n", m.Location.Line, m.Location.Column)
	b.WriteString("**Match**:\n```\n" + m.MatchedContent + "\n```\n")
	b.WriteString("**Context**:\n```\n" + m.Snippet + "\n```\n")

	if vr := m.ValidationResult; vr != nil {
		b.WriteString("\n### Validation Result\n\n")
		fmt.Fprintf(&b, "* **Status**: %s\n", validationLabel(vr.Status))
		if vr.Confidence > 0 {
			fmt.Fprintf(&b, "* **Confidence**: %.0f%%\n", vr.Confidence*100)
		}
		if vr.Message != "" {
			fmt.Fprintf(&b, "* **Message**: %s\n", vr.Message)
		}
		if len(vr.Details) > 0 {
			b.WriteString("\n**Details**:\n\n")
			// The scanner's JSON always carried details with sorted keys (encoding/json sorts maps)
			for _, key := range sortedKeys(vr.Details) {
				fmt.Fprintf(&b, "  - %s: %s\n", key, vr.Details[key])
			}
		}
	}

	if isJWT(m) {
		expired, payload := JWTExpired(strings.TrimSpace(m.MatchedContent), now)
		b.WriteString("\n### JWT Analysis\n\n")
		if expired {
			b.WriteString("**Expired**: True\n\n")
		} else {
			b.WriteString("**Expired**: False\n\n")
		}
		b.WriteString("**Decoded Payload**:\n```\n")
		b.WriteString(pyDumpsIndent2(payload))
		b.WriteString("\n```\n")
	}
	return b.String()
}

// Build turns a scan's matches into the result file-enrichment stores: every match is kept in the results, and each
// becomes a finding except expired JWTs.
func Build(objectID, projectID, workflowID string, matches []models.MatchInfo, stats models.ScanStats, now time.Time) models.TitusEnrichmentResult {
	if matches == nil {
		matches = []models.MatchInfo{}
	}
	result := models.TitusEnrichmentResult{
		ObjectID:   objectID,
		ProjectID:  projectID,
		ModuleName: models.TitusModuleName,
		WorkflowID: workflowID,
		Results:    models.TitusResults{Matches: matches, Stats: stats},
		Findings:   []models.TitusFinding{},
	}
	for _, m := range matches {
		if isJWT(m) {
			if expired, _ := JWTExpired(strings.TrimSpace(m.MatchedContent), now); expired {
				continue
			}
		}
		result.Findings = append(result.Findings, models.TitusFinding{
			Category:    models.FindingCategoryCredential,
			FindingName: FindingName(m),
			OriginType:  models.FindingOriginEnrichmentModule,
			OriginName:  models.TitusModuleName,
			ObjectID:    objectID,
			Severity:    Severity(m),
			RawData:     models.TitusFindingRawData{Match: m},
			Data: []models.FindingSummary{{
				Type:     models.FindingSummaryType,
				Metadata: models.FindingSummaryMetadata{Summary: Summary(m, uuid.NewString(), now)},
			}},
		})
	}
	return result
}
