package scanner

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/praetorian-inc/titus"
	"github.com/praetorian-inc/titus/pkg/types"
)

// countingValidator answers every match as valid, counting the calls (no outside API is reached).
type countingValidator struct{ calls atomic.Int32 }

func (v *countingValidator) ValidateAsync(_ context.Context, _ *types.Match) <-chan *types.ValidationResult {
	v.calls.Add(1)
	ch := make(chan *types.ValidationResult, 1)
	ch <- types.NewValidationResult(types.StatusValid, 1, "ok")
	return ch
}

const secretText = "aws_access_key_id=AKIADEADBEEFDEADBEEF\naws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"

func scanWith(t *testing.T, v MatchValidator, validate bool) []bool {
	t.Helper()
	ts, err := titus.NewScanner()
	if err != nil {
		t.Fatalf("NewScanner: %v", err)
	}
	sc := New(ts, Options{MaxFileSizeMB: 1, MaxMatchesPerFile: 10, Validator: v})
	t.Cleanup(func() { _ = sc.Close() })
	path := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(path, []byte(secretText), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := sc.ScanFile(context.Background(), path, "f.txt", validate)
	if err != nil {
		t.Fatalf("ScanFile: %v", err)
	}
	if len(result.Matches) == 0 {
		t.Fatal("the test text yields no match")
	}
	validated := make([]bool, len(result.Matches))
	for i, m := range result.Matches {
		validated[i] = m.ValidationResult != nil
	}
	return validated
}

func TestScanValidatesOnlyWhenAsked(t *testing.T) {
	v := &countingValidator{}
	for _, validated := range scanWith(t, v, true) {
		if !validated {
			t.Fatal("a match was not validated")
		}
	}
	if v.calls.Load() == 0 {
		t.Fatal("the validator was not called")
	}
}

func TestScanDoesNotValidateWithoutTheFlag(t *testing.T) {
	v := &countingValidator{}
	for _, validated := range scanWith(t, v, false) {
		if validated {
			t.Fatal("a match was validated")
		}
	}
	if n := v.calls.Load(); n != 0 {
		t.Fatalf("the validator was called %d times", n)
	}
}

func TestScanDoesNotValidateWithoutAValidator(t *testing.T) {
	for _, validated := range scanWith(t, nil, true) {
		if validated {
			t.Fatal("a match was validated without a validator (validation off for the deployment)")
		}
	}
}
