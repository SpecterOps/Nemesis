package logsafe

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing"
)

func TestErrorClassLeavesOutMessages(t *testing.T) {
	err := fmt.Errorf("failed to read file /tmp/secret-report.docx: %w",
		&fs.PathError{Op: "open", Path: "/tmp/secret-report.docx", Err: errors.New("denied")})
	got := ErrorClass(err)
	if strings.Contains(got, "secret-report") || strings.Contains(got, "denied") {
		t.Fatalf("ErrorClass leaks the message: %q", got)
	}
	if got != "*fs.PathError>*errors.errorString" {
		t.Fatalf("ErrorClass = %q", got)
	}
}

func TestErrorClassOfNilAndPlainErrors(t *testing.T) {
	if got := ErrorClass(nil); got != "" {
		t.Fatalf("ErrorClass(nil) = %q", got)
	}
	if got := ErrorClass(errors.New("x")); got != "*errors.errorString" {
		t.Fatalf("ErrorClass(errors.New) = %q", got)
	}
	if got := ErrorClass(fmt.Errorf("only a message %d", 1)); got != "*errors.errorString" {
		t.Fatalf("ErrorClass(fmt.Errorf) = %q", got)
	}
}
