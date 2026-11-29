package output

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/fecailabs/thicket/internal/parse"
	"github.com/fecailabs/thicket/internal/scan"
)

func TestWriteSARIF(t *testing.T) {
	findings := []scan.Finding{{
		Package: parse.Package{Ecosystem: "npm", Name: "lodash", Version: "4.17.11"},
		Vulns: []scan.Vulnerability{{
			ID: "GHSA-p6mc", CVE: "CVE-2019-10744", Severity: "CRITICAL",
			Summary: "prototype pollution", FixedIn: []string{"4.17.12"},
		}},
	}}
	var buffer bytes.Buffer
	if err := WriteSARIF(&buffer, findings); err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(buffer.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("expected sarif 2.1.0, got %v", parsed["version"])
	}
}
