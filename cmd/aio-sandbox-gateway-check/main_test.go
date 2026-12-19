package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunDirectoryCI(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "compose.yml"), []byte("services:\n  s:\n    image: ghcr.io/agent-infra/sandbox:1.11.0\n    ports:\n      - \"8080:8080\"\n"), 0o644)
	os.MkdirAll(filepath.Join(dir, "node_modules", "x"), 0o755)
	os.WriteFile(filepath.Join(dir, "node_modules", "x", "c.yml"), []byte("image: ghcr.io/agent-infra/sandbox:1.11.0\n"), 0o644)
	var out, errb bytes.Buffer
	if code := run([]string{"-ci", dir}, &out, &errb); code != 2 {
		t.Fatalf("exit %d, out=%s err=%s", code, out.String(), errb.String())
	}
	if strings.Contains(out.String(), "node_modules") {
		t.Fatal("node_modules should be skipped")
	}
	if !strings.Contains(out.String(), "gateway-published") {
		t.Fatal(out.String())
	}
}

func TestRunCleanJSON(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "a.yml"), []byte("image: nginx:1.29\n"), 0o644)
	var out, errb bytes.Buffer
	if code := run([]string{"-ci", "-json", dir}, &out, &errb); code != 0 {
		t.Fatalf("exit %d", code)
	}
	var rs []Result
	if err := json.Unmarshal(out.Bytes(), &rs); err != nil || len(rs) != 0 {
		t.Fatalf("want [], got %q (%v)", out.String(), err)
	}
}

func TestRunNoArgs(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb); code != 1 {
		t.Fatalf("exit %d", code)
	}
}
