package scan

import (
	"testing"

	"github.com/fecailabs/thicket/internal/parse"
)

func TestApplyIgnore(t *testing.T) {
	findings := []Finding{
		{Package: parse.Package{Name: "left-pad"}, Vulns: []Vulnerability{
			{ID: "GHSA-x", CVE: "CVE-1"},
			{ID: "GHSA-y", CVE: "CVE-2"},
		}},
		{Package: parse.Package{Name: "evil"}, Vulns: []Vulnerability{{ID: "GHSA-z"}}},
	}
	out := ApplyIgnore(findings, map[string]bool{"CVE-1": true, "evil": true})
	if len(out) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(out))
	}
	if len(out[0].Vulns) != 1 || out[0].Vulns[0].CVE != "CVE-2" {
		t.Fatalf("expected only CVE-2, got %+v", out[0].Vulns)
	}
}

func TestFailsThreshold(t *testing.T) {
	findings := []Finding{{Vulns: []Vulnerability{{Severity: "MEDIUM"}}}}
	if FailsThreshold(findings, "high") {
		t.Fatal("medium should not fail a high threshold")
	}
	if !FailsThreshold(findings, "low") {
		t.Fatal("medium should fail a low threshold")
	}
	exploited := []Finding{{Vulns: []Vulnerability{{Severity: "LOW", KnownExploited: true}}}}
	if !FailsThreshold(exploited, "critical") {
		t.Fatal("known-exploited should always fail")
	}
}
