// Package logsafe keeps sensitive data out of the service's logs.
//
// Logs may be kept as long as operators like, so they hold ids, counts and durations only: no file names or paths,
// project names, file content, matched secrets or snippets. An error's text can carry any of those (a path in an
// *fs.PathError, a value in a parse error), so errors are logged by their class: ErrorClass.
package logsafe

import (
	"errors"
	"fmt"
	"strings"
)

// wrappers say nothing about what went wrong: they are skipped in an error's class.
var wrappers = map[string]bool{
	"*fmt.wrapError":    true,
	"*fmt.wrapErrors":   true,
	"*errors.joinError": true,
}

// ErrorClass names what ERR is made of, outermost first ("*url.Error>*net.OpError"), without any of its messages.
// Sentinel errors created with errors.New, which have no type of their own, show as "*errors.errorString".
func ErrorClass(err error) string {
	if err == nil {
		return ""
	}
	var classes []string
	seen := map[string]bool{}
	for e := err; e != nil; e = errors.Unwrap(e) {
		class := fmt.Sprintf("%T", e)
		if wrappers[class] || seen[class] {
			continue
		}
		seen[class] = true
		classes = append(classes, class)
	}
	if len(classes) == 0 {
		return fmt.Sprintf("%T", err)
	}
	return strings.Join(classes, ">")
}
