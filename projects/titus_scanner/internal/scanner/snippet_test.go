package scanner

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestBuildSnippet_ShortPartsUnchanged(t *testing.T) {
	matched, snippet := buildSnippet([]byte("key = "), []byte("AKIAEXAMPLE"), []byte(" # aws"), 512)
	if matched != "AKIAEXAMPLE" {
		t.Fatalf("matched = %q", matched)
	}
	if snippet != "key = [AKIAEXAMPLE] # aws" {
		t.Fatalf("snippet = %q", snippet)
	}
}

func TestBuildSnippet_LongBeforeKeepsMatch(t *testing.T) {
	// Titus' Before context can be ~4 KB on one long line; the match must survive.
	before := strings.Repeat("a", 4000) + "NEAR"
	after := "FOLLOW" + strings.Repeat("z", 4000)
	matched, snippet := buildSnippet([]byte(before), []byte("SECRET"), []byte(after), 512)
	if matched != "SECRET" {
		t.Fatalf("matched = %q", matched)
	}
	if !strings.Contains(snippet, "NEAR[SECRET]FOLLOW") {
		t.Fatalf("match and its adjacent context missing from snippet: %q...", snippet[:80])
	}
	if want := 512 + len("[SECRET]") + 512; len(snippet) != want {
		t.Fatalf("snippet length = %d, want %d", len(snippet), want)
	}
	if !strings.HasPrefix(snippet, strings.Repeat("a", 508)+"NEAR[") {
		t.Fatal("before context should keep its last bytes")
	}
}

func TestBuildSnippet_LongMatchTruncated(t *testing.T) {
	matched, snippet := buildSnippet([]byte("x="), []byte(strings.Repeat("m", 2000)), []byte(";"), 512)
	if len(matched) != 512 {
		t.Fatalf("matched length = %d", len(matched))
	}
	if snippet != "x=["+matched+"];" {
		t.Fatalf("unexpected snippet")
	}
}

func TestBuildSnippet_EmptyParts(t *testing.T) {
	matched, snippet := buildSnippet(nil, []byte("tok"), nil, 512)
	if matched != "tok" || snippet != "[tok]" {
		t.Fatalf("got %q %q", matched, snippet)
	}
	matched, snippet = buildSnippet(nil, nil, nil, 512)
	if matched != "" || snippet != "[]" {
		t.Fatalf("got %q %q", matched, snippet)
	}
}

func TestBuildSnippet_CutsOnRuneBoundaries(t *testing.T) {
	before := strings.Repeat("é", 300) // 600 bytes of 2-byte runes
	after := strings.Repeat("日", 300)  // 900 bytes of 3-byte runes
	match := strings.Repeat("ü", 300)
	matched, snippet := buildSnippet([]byte(before), []byte(match), []byte(after), 511)
	if !utf8.ValidString(snippet) || !utf8.ValidString(matched) {
		t.Fatal("snippet split a UTF-8 rune")
	}
	if len(matched) > 511 || len(snippet) > 3*511+2 {
		t.Fatalf("limits exceeded: matched=%d snippet=%d", len(matched), len(snippet))
	}
	if !strings.Contains(snippet, "é[ü") || !strings.Contains(snippet, "ü]日") {
		t.Fatal("context next to the match was dropped")
	}
}

func TestBuildSnippet_BinaryDataCutAtLimit(t *testing.T) {
	bin := []byte(strings.Repeat("\x80", 1000)) // continuation bytes only: no rune boundary to find
	matched, snippet := buildSnippet(bin, []byte("S"), bin, 100)
	if matched != "S" || len(snippet) != 100+3+100 {
		t.Fatalf("got matched=%q len=%d", matched, len(snippet))
	}
}
