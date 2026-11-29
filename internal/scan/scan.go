package scan

import (
	"context"
	"sort"
	"strings"

	"github.com/fecailabs/thicket/internal/osv"
	"github.com/fecailabs/thicket/internal/parse"
)

type Vulnerability struct {
	ID             string   `json:"id"`
	CVE            string   `json:"cve,omitempty"`
	Aliases        []string `json:"aliases,omitempty"`
	Summary        string   `json:"summary,omitempty"`
	Severity       string   `json:"severity,omitempty"`
	CVSS           string   `json:"cvss,omitempty"`
	FixedIn        []string `json:"fixedIn,omitempty"`
	KnownExploited bool     `json:"knownExploited,omitempty"`
	KevDateAdded   string   `json:"kevDateAdded,omitempty"`
	EPSS           float64  `json:"epss,omitempty"`
	Exploits       []string `json:"exploits,omitempty"`
}

type Finding struct {
	Package parse.Package   `json:"package"`
	Vulns   []Vulnerability `json:"vulns"`
}

func Run(ctx context.Context, client *osv.Client, packages []parse.Package) ([]Finding, error) {
	ids, err := client.Query(ctx, packages)
	if err != nil {
		return nil, err
	}
	var findings []Finding
	for index, pkg := range packages {
		if len(ids[index]) == 0 {
			continue
		}
		finding := Finding{Package: pkg}
		for _, id := range ids[index] {
			vuln, fetchErr := client.Fetch(ctx, id)
			if fetchErr != nil {
				continue
			}
			finding.Vulns = append(finding.Vulns, Vulnerability{
				ID:       vuln.ID,
				CVE:      cveAlias(vuln.Aliases),
				Aliases:  vuln.Aliases,
				Summary:  vuln.Summary,
				Severity: strings.ToUpper(vuln.Severity),
				CVSS:     vuln.CVSS,
				FixedIn:  vuln.FixedFor(pkg.Name, pkg.Ecosystem),
			})
		}
		finding.Vulns = dedupeVulns(finding.Vulns)
		if len(finding.Vulns) > 0 {
			findings = append(findings, finding)
		}
	}
	return findings, nil
}

func dedupeVulns(vulns []Vulnerability) []Vulnerability {
	byCVE := make(map[string]int)
	var out []Vulnerability
	for _, vuln := range vulns {
		if vuln.CVE == "" {
			out = append(out, vuln)
			continue
		}
		if index, ok := byCVE[vuln.CVE]; ok {
			existing := out[index]
			if !strings.HasPrefix(existing.ID, "GHSA") && strings.HasPrefix(vuln.ID, "GHSA") {
				existing.ID = vuln.ID
			}
			if existing.Severity == "" {
				existing.Severity = vuln.Severity
			}
			if len(existing.FixedIn) == 0 {
				existing.FixedIn = vuln.FixedIn
			}
			if existing.Summary == "" {
				existing.Summary = vuln.Summary
			}
			out[index] = existing
			continue
		}
		byCVE[vuln.CVE] = len(out)
		out = append(out, vuln)
	}
	return out
}

func CollectCVEs(findings []Finding) []string {
	seen := make(map[string]bool)
	var ids []string
	for _, finding := range findings {
		for _, vuln := range finding.Vulns {
			if vuln.CVE != "" && !seen[vuln.CVE] {
				seen[vuln.CVE] = true
				ids = append(ids, vuln.CVE)
			}
		}
	}
	return ids
}

func Prioritize(findings []Finding) {
	for index := range findings {
		vulns := findings[index].Vulns
		sort.SliceStable(vulns, func(a, b int) bool {
			if vulns[a].KnownExploited != vulns[b].KnownExploited {
				return vulns[a].KnownExploited
			}
			hasA := len(vulns[a].Exploits) > 0
			hasB := len(vulns[b].Exploits) > 0
			if hasA != hasB {
				return hasA
			}
			if vulns[a].EPSS != vulns[b].EPSS {
				return vulns[a].EPSS > vulns[b].EPSS
			}
			return severityRank(vulns[a].Severity) > severityRank(vulns[b].Severity)
		})
	}
}

func FilterExploited(findings []Finding) []Finding {
	var out []Finding
	for _, finding := range findings {
		var kept []Vulnerability
		for _, vuln := range finding.Vulns {
			if vuln.KnownExploited || len(vuln.Exploits) > 0 {
				kept = append(kept, vuln)
			}
		}
		if len(kept) > 0 {
			finding.Vulns = kept
			out = append(out, finding)
		}
	}
	return out
}

func HasActionable(findings []Finding) bool {
	for _, finding := range findings {
		for _, vuln := range finding.Vulns {
			if vuln.KnownExploited || severityRank(vuln.Severity) >= 4 {
				return true
			}
		}
	}
	return false
}

func ApplyIgnore(findings []Finding, ignore map[string]bool) []Finding {
	if len(ignore) == 0 {
		return findings
	}
	var out []Finding
	for _, finding := range findings {
		if ignore[finding.Package.Name] {
			continue
		}
		var kept []Vulnerability
		for _, vuln := range finding.Vulns {
			if ignore[vuln.ID] || (vuln.CVE != "" && ignore[vuln.CVE]) {
				continue
			}
			suppressed := false
			for _, alias := range vuln.Aliases {
				if ignore[alias] {
					suppressed = true
					break
				}
			}
			if suppressed {
				continue
			}
			kept = append(kept, vuln)
		}
		if len(kept) > 0 {
			finding.Vulns = kept
			out = append(out, finding)
		}
	}
	return out
}

func FailsThreshold(findings []Finding, minSeverity string) bool {
	threshold := severityRank(strings.ToUpper(minSeverity))
	for _, finding := range findings {
		for _, vuln := range finding.Vulns {
			if vuln.KnownExploited || severityRank(vuln.Severity) >= threshold {
				return true
			}
		}
	}
	return false
}

func cveAlias(aliases []string) string {
	for _, alias := range aliases {
		if strings.HasPrefix(alias, "CVE-") {
			return alias
		}
	}
	return ""
}

func severityRank(severity string) int {
	switch strings.ToUpper(severity) {
	case "CRITICAL":
		return 4
	case "HIGH":
		return 3
	case "MEDIUM", "MODERATE":
		return 2
	case "LOW":
		return 1
	default:
		return 0
	}
}
