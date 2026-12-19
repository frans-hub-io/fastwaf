// Package conformance runs the Gateway API v1.7.1 conformance suite against the FastWAF
// gateway controller with the run-B changes of the gateway spike contract (section 5.4): the
// base Gateways get TCP and TLS listeners instead of HTTP and HTTPS ones, and the tests that
// need HTTP or HTTPS listeners, or cross-namespace certificates, are skipped.
//
// Run A (the unmodified suite) is the upstream TestConformance of
// sigs.k8s.io/gateway-api/conformance; see run.sh.
package conformance

import (
	"bufio"
	"bytes"
	"embed"
	"io/fs"
	"strings"
	"testing"

	"sigs.k8s.io/gateway-api/conformance"
)

//go:embed base-manifests.yaml skip-list.txt
var files embed.FS

// SkipList is the run-B skip list, one ShortName per line.
func SkipList(t *testing.T) []string {
	data, err := files.ReadFile("skip-list.txt")
	if err != nil {
		t.Fatalf("skip list: %v", err)
	}
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		if s := strings.TrimSpace(sc.Text()); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func TestRunB(t *testing.T) {
	opts := conformance.DefaultOptions(t)
	opts.ManifestFS = append([]fs.FS{files}, opts.ManifestFS...)
	opts.BaseManifests = "base-manifests.yaml"
	opts.SkipTests = append(opts.SkipTests, SkipList(t)...)
	conformance.RunConformanceWithOptions(t, opts)
}
