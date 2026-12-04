package sbom

import (
	"encoding/json"
	"io"
	"net/url"
	"strings"

	"github.com/fecailabs/thicket/internal/parse"
	"github.com/fecailabs/thicket/internal/scan"
)

var purlEcosystem = map[string]string{
	"npm":      "npm",
	"golang":   "Go",
	"pypi":     "PyPI",
	"cargo":    "crates.io",
	"gem":      "RubyGems",
	"composer": "Packagist",
	"maven":    "Maven",
	"nuget":    "NuGet",
}

var ecosystemPurl = map[string]string{
	"npm":       "npm",
	"Go":        "golang",
	"PyPI":      "pypi",
	"crates.io": "cargo",
	"RubyGems":  "gem",
	"Packagist": "composer",
	"Maven":     "maven",
	"NuGet":     "nuget",
}

type document struct {
	Components []component `json:"components"`
}

type component struct {
	Purl string `json:"purl"`
}

func Parse(data []byte) ([]parse.Package, error) {
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []parse.Package
	for _, item := range doc.Components {
		if pkg, ok := fromPurl(item.Purl); ok {
			out = append(out, pkg)
		}
	}
	return out, nil
}

func fromPurl(purl string) (parse.Package, bool) {
	if !strings.HasPrefix(purl, "pkg:") {
		return parse.Package{}, false
	}
	body := purl[len("pkg:"):]
	if index := strings.IndexAny(body, "?#"); index >= 0 {
		body = body[:index]
	}
	at := strings.LastIndex(body, "@")
	if at < 0 {
		return parse.Package{}, false
	}
	version, coordinate := body[at+1:], body[:at]
	slash := strings.Index(coordinate, "/")
	if slash < 0 {
		return parse.Package{}, false
	}
	ecosystem, ok := purlEcosystem[coordinate[:slash]]
	if !ok {
		return parse.Package{}, false
	}
	rest := decode(coordinate[slash+1:])
	version = decode(version)
	name := rest
	if ecosystem == "Maven" {
		if last := strings.LastIndex(rest, "/"); last >= 0 {
			name = rest[:last] + ":" + rest[last+1:]
		}
	}
	if name == "" || version == "" {
		return parse.Package{}, false
	}
	return parse.Package{Ecosystem: ecosystem, Name: name, Version: version, Source: "sbom"}, true
}

func decode(value string) string {
	if decoded, err := url.PathUnescape(value); err == nil {
		return decoded
	}
	return value
}

func toPurl(pkg parse.Package) string {
	kind, ok := ecosystemPurl[pkg.Ecosystem]
	if !ok {
		return ""
	}
	name := pkg.Name
	if pkg.Ecosystem == "Maven" {
		name = strings.Replace(name, ":", "/", 1)
	}
	return "pkg:" + kind + "/" + name + "@" + pkg.Version
}

type outDocument struct {
	BomFormat       string    `json:"bomFormat"`
	SpecVersion     string    `json:"specVersion"`
	Version         int       `json:"version"`
	Components      []outComp `json:"components"`
	Vulnerabilities []outVuln `json:"vulnerabilities,omitempty"`
}

type outComp struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Purl    string `json:"purl,omitempty"`
}

type outVuln struct {
	ID      string      `json:"id"`
	Source  outSource   `json:"source"`
	Ratings []outRating `json:"ratings,omitempty"`
	Affects []outAffect `json:"affects,omitempty"`
}

type outSource struct {
	Name string `json:"name"`
}

type outRating struct {
	Severity string `json:"severity"`
}

type outAffect struct {
	Ref string `json:"ref"`
}

func Write(writer io.Writer, findings []scan.Finding) error {
	doc := outDocument{BomFormat: "CycloneDX", SpecVersion: "1.5", Version: 1}
	seen := make(map[string]bool)
	for _, finding := range findings {
		purl := toPurl(finding.Package)
		key := finding.Package.Ecosystem + "|" + finding.Package.Name + "|" + finding.Package.Version
		if !seen[key] {
			seen[key] = true
			doc.Components = append(doc.Components, outComp{
				Type:    "library",
				Name:    finding.Package.Name,
				Version: finding.Package.Version,
				Purl:    purl,
			})
		}
		for _, vuln := range finding.Vulns {
			id := vuln.CVE
			if id == "" {
				id = vuln.ID
			}
			entry := outVuln{ID: id, Source: outSource{Name: "OSV"}}
			if vuln.Severity != "" {
				entry.Ratings = []outRating{{Severity: strings.ToLower(vuln.Severity)}}
			}
			if purl != "" {
				entry.Affects = []outAffect{{Ref: purl}}
			}
			doc.Vulnerabilities = append(doc.Vulnerabilities, entry)
		}
	}
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	return encoder.Encode(doc)
}
