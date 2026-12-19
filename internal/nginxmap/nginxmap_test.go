package nginxmap

import (
	"strings"
	"testing"
)

func rules(t *testing.T, conf string) map[string]Severity {
	t.Helper()
	fs, err := Scan(strings.NewReader(conf))
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]Severity{}
	for _, f := range fs {
		m[f.Rule] = f.Severity
	}
	return m
}

func TestExtensionExemptionOnRequestURI(t *testing.T) {
	got := rules(t, `map "$request_method:$request_uri" $target {
    default @auth;
    "~*^GET:.+\.(js|css|json)$" @proxy_without_auth; # static
}`)
	if got["request-uri-extension-exemption"] != High {
		t.Fatalf("want high, got %v", got)
	}
	if got["map-on-request-uri"] != Info {
		t.Fatalf("want info map-on-request-uri, got %v", got)
	}
}

func TestExtensionOnRequestURINotAuthValueIsWarn(t *testing.T) {
	got := rules(t, "map $request_uri $cache {\n  ~\\.json$ static;\n}\n")
	if got["request-uri-extension-exemption"] != Warn {
		t.Fatalf("want warn, got %v", got)
	}
}

func TestURIIsFine(t *testing.T) {
	got := rules(t, `map "$request_method:$uri" $target {
    "~*^GET:.+\.(js|css|json)$" @proxy_without_auth;
}`)
	if len(got) != 0 {
		t.Fatalf("want nothing, got %v", got)
	}
}

func TestAnchoredNoAuthWithoutExtension(t *testing.T) {
	got := rules(t, "map $request_uri $skip {\n  \"~^/public/.*$\" skip_auth;\n}\n")
	if got["request-uri-anchored-exemption"] != Warn {
		t.Fatalf("want warn, got %v", got)
	}
}

func TestExactEntriesIgnored(t *testing.T) {
	got := rules(t, "map $request_uri $x {\n  /v1/ping noauth;\n  default auth;\n}\n")
	if _, ok := got["request-uri-extension-exemption"]; ok {
		t.Fatalf("exact entry should not be flagged: %v", got)
	}
}

func TestCommentedMapIgnored(t *testing.T) {
	got := rules(t, "# map \"$request_uri\" $x {\n#  \"~\\.json$\" noauth;\n# }\n")
	if len(got) != 0 {
		t.Fatalf("want nothing, got %v", got)
	}
}
