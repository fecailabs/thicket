package sbom

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/fecailabs/thicket/internal/parse"
	"github.com/fecailabs/thicket/internal/scan"
)

func TestParsePurls(t *testing.T) {
	data := []byte(`{"components":[
		{"purl":"pkg:npm/lodash@4.17.11"},
		{"purl":"pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8"},
		{"purl":"pkg:golang/github.com/foo/bar@1.2.3"},
		{"name":"no-purl","version":"1.0.0"}
	]}`)
	packages, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]parse.Package{
		"lodash":                                      {Ecosystem: "npm", Name: "lodash", Version: "4.17.11"},
		"com.fasterxml.jackson.core:jackson-databind": {Ecosystem: "Maven", Name: "com.fasterxml.jackson.core:jackson-databind", Version: "2.9.8"},
		"github.com/foo/bar":                          {Ecosystem: "Go", Name: "github.com/foo/bar", Version: "1.2.3"},
	}
	if len(packages) != 3 {
		t.Fatalf("expected 3 packages (no-purl skipped), got %d: %+v", len(packages), packages)
	}
	for _, pkg := range packages {
		expected, ok := want[pkg.Name]
		if !ok || pkg.Ecosystem != expected.Ecosystem || pkg.Version != expected.Version {
			t.Fatalf("unexpected package: %+v", pkg)
		}
	}
}

func TestWriteValidCycloneDX(t *testing.T) {
	findings := []scan.Finding{{
		Package: parse.Package{Ecosystem: "npm", Name: "lodash", Version: "4.17.11"},
		Vulns:   []scan.Vulnerability{{ID: "GHSA-x", CVE: "CVE-2020-28500", Severity: "MODERATE"}},
	}}
	var buffer bytes.Buffer
	if err := Write(&buffer, findings); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buffer.Bytes(), &doc); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if doc["bomFormat"] != "CycloneDX" || doc["specVersion"] != "1.5" {
		t.Fatalf("unexpected sbom header: %v", doc)
	}
}
