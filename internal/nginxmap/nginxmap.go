// Package nginxmap finds nginx `map` blocks that decide routing (or authentication) from a key
// that contains $request_uri and use regex entries anchored at the end of the string.
//
// $request_uri is the raw URI *with* its query string, so an entry such as
// `~^GET:.+\.(js|css|json)$` also matches `/v1/file/download?path=/etc/passwd&x=.json`. That is
// the root cause of CVE-2026-147579 in AIO Sandbox through 1.11.0. $uri (normalised path, no
// arguments) does not have this problem.
package nginxmap

import (
	"bufio"
	"io"
	"regexp"
	"strings"
)

// Severity of a finding.
type Severity string

const (
	High Severity = "high"
	Warn Severity = "warn"
	Info Severity = "info"
)

// Finding is one issue in a config file.
type Finding struct {
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	Line     int      `json:"line"`
	Detail   string   `json:"detail"`
}

var (
	mapOpen = regexp.MustCompile(`^\s*map\s+("[^"]*"|\S+)\s+(\$\w+)\s*\{`)
	// A regex entry: optional quote, ~ or ~*, the pattern, then the value.
	entry = regexp.MustCompile(`^\s*"?(~\*?)([^"\s]+|"[^"]*")"?\s+(\S+?);`)
	// Pattern that ends in a file-extension test, e.g. \.(js|css)$ or \.json$.
	extTail = regexp.MustCompile(`\\\.\(?[A-Za-z0-9|]+\)?\$$`)
	// Values that read like "skip authentication".
	noAuthValue = regexp.MustCompile(`(?i)(without_auth|no_?auth|noauth|unauth|public|skip_?auth|bypass|anonymous|open)`)
)

// Scan reads an nginx config and returns findings.
func Scan(r io.Reader) ([]Finding, error) {
	var out []Finding
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	n := 0
	inMap := false
	keyHasRequestURI := false
	mapVar := ""
	depth := 0
	for sc.Scan() {
		n++
		line := stripComment(sc.Text())
		if !inMap {
			if m := mapOpen.FindStringSubmatch(line); m != nil {
				inMap = true
				depth = 1
				mapVar = m[2]
				keyHasRequestURI = strings.Contains(m[1], "$request_uri")
				if keyHasRequestURI {
					out = append(out, Finding{Rule: "map-on-request-uri", Severity: Info, Line: n,
						Detail: "map " + mapVar + " is keyed on $request_uri, which includes the query string; prefer $uri"})
				}
				// one-line map: "map ... { ... }" is rare; fall through to close check
				if strings.Count(line, "}") >= strings.Count(line, "{") {
					inMap = false
				}
			}
			continue
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if depth <= 0 {
			inMap = false
			continue
		}
		if !keyHasRequestURI {
			continue
		}
		m := entry.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		pat := strings.Trim(m[2], `"`)
		val := m[3]
		if !strings.HasSuffix(pat, "$") {
			continue
		}
		if extTail.MatchString(pat) {
			sev := Warn
			why := "regex ends in a file-extension test over $request_uri: a query string such as ?x=.json makes it match any path"
			if noAuthValue.MatchString(val) {
				sev = High
				why = "regex ends in a file-extension test over $request_uri and routes to " + val +
					": appending ?x=<ext> to a protected path skips authentication (pattern of CVE-2026-147579)"
			}
			out = append(out, Finding{Rule: "request-uri-extension-exemption", Severity: sev, Line: n, Detail: why})
			continue
		}
		if noAuthValue.MatchString(val) {
			out = append(out, Finding{Rule: "request-uri-anchored-exemption", Severity: Warn, Line: n,
				Detail: "end-anchored regex over $request_uri routes to " + val + "; the query string is part of what it matches"})
		}
	}
	return out, sc.Err()
}

func stripComment(s string) string {
	// nginx comments start with # outside quotes; good enough for map blocks.
	inQ := false
	for i, c := range s {
		switch c {
		case '"':
			inQ = !inQ
		case '#':
			if !inQ {
				return s[:i]
			}
		}
	}
	return s
}
