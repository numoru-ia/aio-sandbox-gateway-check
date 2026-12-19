// Command aio-sandbox-gateway-check reviews deployment files and nginx configs, offline, for
// AIO Sandbox (agent-infra/sandbox) releases affected by CVE-2026-147579, gateway ports published
// on every interface, and nginx auth maps keyed on $request_uri with extension exemptions.
//
// It reads files only. It never connects to a sandbox, a registry or any other service.
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/numoru-ia/aio-sandbox-gateway-check/internal/deploy"
	"github.com/numoru-ia/aio-sandbox-gateway-check/internal/nginxmap"
)

const maxFile = 2 << 20

// Result is one finding with its file.
type Result struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
}

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "dist": true, "bin": true}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fl := flag.NewFlagSet("aio-sandbox-gateway-check", flag.ContinueOnError)
	fl.SetOutput(stderr)
	ci := fl.Bool("ci", false, "exit 2 when there is at least one high finding")
	asJSON := fl.Bool("json", false, "print findings as JSON")
	fl.Usage = func() {
		fmt.Fprintln(stderr, "usage: aio-sandbox-gateway-check [-ci] [-json] PATH...")
		fmt.Fprintln(stderr, "PATH can be a file or a directory (walked recursively). Nothing is fetched from the network.")
		fl.PrintDefaults()
	}
	if err := fl.Parse(args); err != nil {
		return 1
	}
	if fl.NArg() == 0 {
		fl.Usage()
		return 1
	}
	var results []Result
	for _, root := range fl.Args() {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if p != root && skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			rs, err := scanFile(p)
			if err != nil {
				return err
			}
			results = append(results, rs...)
			return nil
		})
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
	}
	sort.SliceStable(results, func(i, j int) bool {
		if rank(results[i].Severity) != rank(results[j].Severity) {
			return rank(results[i].Severity) < rank(results[j].Severity)
		}
		if results[i].File != results[j].File {
			return results[i].File < results[j].File
		}
		return results[i].Line < results[j].Line
	})
	high := 0
	for _, r := range results {
		if r.Severity == "high" {
			high++
		}
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if results == nil {
			results = []Result{}
		}
		if err := enc.Encode(results); err != nil {
			return 1
		}
	} else if len(results) == 0 {
		fmt.Fprintln(stdout, "ok  no AIO Sandbox image or risky nginx auth map found")
	} else {
		for _, r := range results {
			loc := r.File
			if r.Line > 0 {
				loc = fmt.Sprintf("%s:%d", r.File, r.Line)
			}
			fmt.Fprintf(stdout, "%-4s %s %s  %s\n", r.Severity, r.Rule, loc, r.Detail)
		}
	}
	if *ci && high > 0 {
		return 2
	}
	return 0
}

func rank(s string) int {
	switch s {
	case "high":
		return 0
	case "warn":
		return 1
	}
	return 2
}

func scanFile(p string) ([]Result, error) {
	info, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxFile {
		return nil, nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	if bytes.IndexByte(b, 0) >= 0 { // binary
		return nil, nil
	}
	var out []Result
	if bytes.Contains(b, []byte("map")) && bytes.Contains(b, []byte("$request_uri")) {
		found, err := nginxmap.Scan(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		for _, f := range found {
			out = append(out, Result{File: p, Line: f.Line, Rule: f.Rule, Severity: string(f.Severity), Detail: f.Detail})
		}
	}
	if strings.Contains(string(b), "agent-infra/sandbox") || strings.Contains(string(b), "vefaas-public/") {
		found, err := deploy.Scan(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		for _, f := range found {
			out = append(out, Result{File: p, Line: f.Line, Rule: f.Rule, Severity: string(f.Severity), Detail: f.Detail})
		}
	}
	return out, nil
}
