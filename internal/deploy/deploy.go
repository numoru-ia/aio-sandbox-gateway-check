// Package deploy finds AIO Sandbox (agent-infra/sandbox) images in deployment files
// (docker-compose, Kubernetes manifests, Dockerfiles, shell scripts, Terraform…), classifies the
// tag against CVE-2026-147579 and flags gateway ports published on every interface.
//
// It is line-based on purpose: it reads any text file, not only valid YAML. Port findings are per
// file, so a file that defines several services can produce a port finding for a port that
// belongs to another one; the detail says which line to look at.
package deploy

import (
	"bufio"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// Severity of a finding.
type Severity string

const (
	High Severity = "high"
	Warn Severity = "warn"
	Info Severity = "info"
)

// Finding is one issue in a deployment file.
type Finding struct {
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	Line     int      `json:"line"`
	Detail   string   `json:"detail"`
}

var (
	// ghcr.io/agent-infra/sandbox[:tag] and the Volcengine mirrors used by the project README/docs.
	imageRe = regexp.MustCompile(`((?:ghcr\.io/agent-infra/sandbox)|(?:[a-z0-9.-]+\.volces\.com/vefaas-public/(?:all-in-one-sandbox|aio-computer)))(?::([A-Za-z0-9._-]+))?(@sha256:[a-f0-9]{64})?`)
	// Port publishing to container port 8080 (the gateway): "8080:8080", "0.0.0.0:80:8080",
	// "127.0.0.1:8080:8080", -p 9000:8080, - 8080:8080/tcp, published: 8080 … target: 8080 is not handled.
	portRe = regexp.MustCompile(`(?:^|[\s"'\[,=-])((?:\[[0-9a-fA-F:]+\]|[0-9.]+|localhost):)?(\d{1,5}):8080(?:/tcp)?(?:["'\s,\]]|$)`)
	keyRe  = regexp.MustCompile(`\b(SANDBOX_API_KEY|AIO_API_KEY)\b`)
)

// Scan reads one file and returns findings. It returns nil when the file does not reference an
// AIO Sandbox image.
func Scan(r io.Reader) ([]Finding, error) {
	var (
		out      []Finding
		hasImage bool
		hasKey   bool
		ports    []Finding
		lines    int
	)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		lines++
		line := sc.Text()
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "//") {
			continue
		}
		for _, m := range imageRe.FindAllStringSubmatch(line, -1) {
			hasImage = true
			out = append(out, classify(m[1], m[2], m[3] != "", lines))
		}
		if keyRe.MatchString(line) {
			hasKey = true
		}
		for _, m := range portRe.FindAllStringSubmatch(line, -1) {
			host := strings.TrimSuffix(m[1], ":")
			if isLoopback(host) {
				continue
			}
			bind := host
			if bind == "" {
				bind = "all interfaces"
			}
			ports = append(ports, Finding{Rule: "gateway-published", Severity: High, Line: lines,
				Detail: "container port 8080 (the sandbox gateway: shell, files, browser, code-server) published on " + bind +
					" as host port " + m[2] + "; bind to 127.0.0.1 or keep it private behind your own authenticated proxy"})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if !hasImage {
		return nil, nil
	}
	out = append(out, ports...)
	if !hasKey {
		out = append(out, Finding{Rule: "no-api-key", Severity: Warn, Line: 0,
			Detail: "no SANDBOX_API_KEY / AIO_API_KEY in this file: without a key every route is open (by design); " +
				"set it here or confirm it comes from elsewhere"})
	}
	return out, nil
}

func isLoopback(h string) bool {
	h = strings.Trim(h, "[]")
	return h == "localhost" || h == "::1" || strings.HasPrefix(h, "127.")
}

// classify returns the finding for one image reference.
func classify(repo, tag string, pinnedDigest bool, line int) Finding {
	ref := repo
	if tag != "" {
		ref += ":" + tag
	}
	ghcr := strings.HasPrefix(repo, "ghcr.io/")
	switch {
	case tag == "" && pinnedDigest:
		return Finding{Rule: "aio-digest-only", Severity: Warn, Line: line,
			Detail: ref + ": pinned by digest only; check which release it is (1.11.0 is sha256:6328d7fd…)"}
	case tag == "" || tag == "latest":
		if ghcr {
			return Finding{Rule: "aio-1x-vulnerable", Severity: High, Line: line,
				Detail: ref + ": on 2026-12-19 ghcr.io latest had the same digest as 1.11.0 (sha256:6328d7fd…), " +
					"the release where CVE-2026-147579 was demonstrated; no fixed 1.x image exists"}
		}
		return Finding{Rule: "aio-unpinned", Severity: Warn, Line: line,
			Detail: ref + ": unpinned mirror tag; we could not read what it points to. Pin a version and check it against CVE-2026-147579"}
	}
	major, ok := majorOf(tag)
	switch {
	case !ok:
		return Finding{Rule: "aio-unknown-tag", Severity: Warn, Line: line, Detail: ref + ": tag not recognised; check it against CVE-2026-147579"}
	case major <= 1 && tag == "1.11.0":
		return Finding{Rule: "aio-1x-vulnerable", Severity: High, Line: line,
			Detail: ref + ": CVE-2026-147579 (CVSS 4.0 9.3) demonstrated on this release: ?x=.json skips the API key and gives a shell with passwordless sudo; no fix released"}
	case major <= 1:
		return Finding{Rule: "aio-1x-vulnerable", Severity: High, Line: line,
			Detail: ref + ": CVE-2026-147579 is recorded for AIO Sandbox through 1.11.0 (this tag was not tested by the reporter); no fixed 1.x image exists"}
	default:
		return Finding{Rule: "aio-2x", Severity: Info, Line: line,
			Detail: ref + ": aiod-based line; its docs say aiod checks the API key itself on exact paths. Not verified by this tool; keep the port private"}
	}
}

func majorOf(tag string) (int, bool) {
	t := strings.TrimPrefix(tag, "v")
	head, _, _ := strings.Cut(t, ".")
	n, err := strconv.Atoi(head)
	if err != nil || head == "" {
		return 0, false
	}
	return n, true
}
