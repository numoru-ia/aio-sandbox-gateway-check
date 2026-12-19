package deploy

import (
	"strings"
	"testing"
)

func scan(t *testing.T, s string) []Finding {
	t.Helper()
	fs, err := Scan(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func has(fs []Finding, rule string, sev Severity) bool {
	for _, f := range fs {
		if f.Rule == rule && f.Severity == sev {
			return true
		}
	}
	return false
}

func TestNoImageNoFindings(t *testing.T) {
	if fs := scan(t, "image: nginx:1.29\nports:\n  - \"8080:8080\"\n"); fs != nil {
		t.Fatalf("want nil, got %v", fs)
	}
}

func TestTags(t *testing.T) {
	cases := []struct {
		img  string
		rule string
		sev  Severity
	}{
		{"ghcr.io/agent-infra/sandbox", "aio-1x-vulnerable", High},
		{"ghcr.io/agent-infra/sandbox:latest", "aio-1x-vulnerable", High},
		{"ghcr.io/agent-infra/sandbox:1.11.0", "aio-1x-vulnerable", High},
		{"ghcr.io/agent-infra/sandbox:1.0.0.152", "aio-1x-vulnerable", High},
		{"ghcr.io/agent-infra/sandbox:v1", "aio-1x-vulnerable", High},
		{"enterprise-public-cn-beijing.cr.volces.com/vefaas-public/all-in-one-sandbox:1.11.0", "aio-1x-vulnerable", High},
		{"enterprise-public-cn-beijing.cr.volces.com/vefaas-public/all-in-one-sandbox:latest", "aio-unpinned", Warn},
		{"enterprise-public-cn-beijing.cr.volces.com/vefaas-public/aio-computer:2.1.4", "aio-2x", Info},
		{"ghcr.io/agent-infra/sandbox@sha256:6328d7fd2f0ff0b4c147c3d05b3df1ce331f4a482eb6e550ecd64ed1fcf906e7", "aio-digest-only", Warn},
		{"ghcr.io/agent-infra/sandbox:d7ad178386c721ca42c57191ef686faf0bd7e0e2", "aio-unknown-tag", Warn},
	}
	for _, c := range cases {
		fs := scan(t, "image: "+c.img+"\nenvironment:\n  SANDBOX_API_KEY: x\n")
		if !has(fs, c.rule, c.sev) {
			t.Errorf("%s: want %s/%s, got %v", c.img, c.rule, c.sev, fs)
		}
	}
}

func TestPorts(t *testing.T) {
	cases := []struct {
		line    string
		exposed bool
	}{
		{`  - "8080:8080"`, true},
		{`  - 8080:8080/tcp`, true},
		{`  - "0.0.0.0:80:8080"`, true},
		{`docker run -p 9000:8080 ghcr.io/agent-infra/sandbox:1.11.0`, true},
		{`  - "127.0.0.1:8080:8080"`, false},
		{`docker run -p 127.0.0.1:18080:8080 ghcr.io/agent-infra/sandbox:1.11.0`, false},
		{`  - "[::1]:8080:8080"`, false},
		{`  - "localhost:8080:8080"`, false},
		{`  SANDBOX_URL: http://sandbox:8080`, false},
		{`  - "8081:80"`, false},
	}
	for _, c := range cases {
		fs := scan(t, "image: ghcr.io/agent-infra/sandbox:1.11.0\nSANDBOX_API_KEY=x\n"+c.line+"\n")
		if got := has(fs, "gateway-published", High); got != c.exposed {
			t.Errorf("%q: exposed=%v, want %v (%v)", c.line, got, c.exposed, fs)
		}
	}
}

func TestNoKey(t *testing.T) {
	if !has(scan(t, "image: ghcr.io/agent-infra/sandbox:1.11.0\n"), "no-api-key", Warn) {
		t.Fatal("want no-api-key")
	}
	if has(scan(t, "image: ghcr.io/agent-infra/sandbox:1.11.0\n  AIO_API_KEY: ${K}\n"), "no-api-key", Warn) {
		t.Fatal("AIO_API_KEY should count")
	}
}

func TestCommentedImageIgnored(t *testing.T) {
	if fs := scan(t, "# image: ghcr.io/agent-infra/sandbox:1.11.0\n"); fs != nil {
		t.Fatalf("want nil, got %v", fs)
	}
}
