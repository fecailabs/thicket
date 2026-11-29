package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/fecailabs/thicket/internal/scan"
)

const (
	reset   = "\x1b[0m"
	bold    = "\x1b[1m"
	dim     = "\x1b[90m"
	red     = "\x1b[31m"
	orange  = "\x1b[33m"
	yellow  = "\x1b[93m"
	cyan    = "\x1b[36m"
	green   = "\x1b[32m"
	magenta = "\x1b[35m"
)

func WriteJSON(writer io.Writer, findings []scan.Finding) error {
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	return encoder.Encode(findings)
}

func PrintNormal(writer io.Writer, findings []scan.Finding, color bool) {
	if len(findings) == 0 {
		if color {
			fmt.Fprintf(writer, "%sno known vulnerabilities%s\n", green, reset)
		} else {
			fmt.Fprintln(writer, "no known vulnerabilities")
		}
		return
	}
	for _, finding := range findings {
		pkg := finding.Package
		label := fmt.Sprintf("%s@%s", pkg.Name, pkg.Version)
		if color {
			fmt.Fprintf(writer, "\n%s%s%s  %s%s  %d vuln(s)%s\n", bold, label, reset, dim, pkg.Ecosystem, len(finding.Vulns), reset)
		} else {
			fmt.Fprintf(writer, "\n%s  [%s]  %d vuln(s)\n", label, pkg.Ecosystem, len(finding.Vulns))
		}
		for _, vuln := range finding.Vulns {
			printVuln(writer, vuln, color)
		}
	}
}

func printVuln(writer io.Writer, vuln scan.Vulnerability, color bool) {
	identifier := vuln.ID
	if vuln.CVE != "" && vuln.CVE != vuln.ID {
		identifier = fmt.Sprintf("%s (%s)", vuln.ID, vuln.CVE)
	}
	fixed := ""
	if len(vuln.FixedIn) > 0 {
		fixed = "fixed:" + strings.Join(vuln.FixedIn, ",")
	}
	summary := vuln.Summary
	if len(summary) > 80 {
		summary = summary[:80] + "..."
	}
	if color {
		fmt.Fprintf(writer, "  %s%-26s%s %s%-8s%s %s %s%s%s %s%s%s\n",
			bold, identifier, reset, severityColor(vuln.Severity), vuln.Severity, reset,
			tagsOf(vuln), green, fixed, reset, dim, summary, reset)
	} else {
		fmt.Fprintf(writer, "  %-26s %-8s %s %s %s\n", identifier, vuln.Severity, plainTags(vuln), fixed, summary)
	}
}

func tagsOf(vuln scan.Vulnerability) string {
	var parts []string
	if vuln.KnownExploited {
		parts = append(parts, red+bold+"KEV"+reset)
	}
	if len(vuln.Exploits) > 0 {
		parts = append(parts, orange+fmt.Sprintf("exploit:%d", len(vuln.Exploits))+reset)
	}
	if vuln.EPSS > 0 {
		parts = append(parts, magenta+fmt.Sprintf("epss:%.0f%%", vuln.EPSS*100)+reset)
	}
	return strings.Join(parts, " ")
}

func plainTags(vuln scan.Vulnerability) string {
	var parts []string
	if vuln.KnownExploited {
		parts = append(parts, "KEV")
	}
	if len(vuln.Exploits) > 0 {
		parts = append(parts, fmt.Sprintf("exploit:%d", len(vuln.Exploits)))
	}
	if vuln.EPSS > 0 {
		parts = append(parts, fmt.Sprintf("epss:%.0f%%", vuln.EPSS*100))
	}
	return strings.Join(parts, " ")
}

func severityColor(severity string) string {
	switch strings.ToUpper(severity) {
	case "CRITICAL":
		return red
	case "HIGH":
		return orange
	case "MEDIUM", "MODERATE":
		return yellow
	case "LOW":
		return cyan
	default:
		return dim
	}
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	ShortDescription sarifText      `json:"shortDescription"`
	Properties       sarifRuleProps `json:"properties"`
}

type sarifRuleProps struct {
	Severity string `json:"severity,omitempty"`
	CVE      string `json:"cve,omitempty"`
}

type sarifResult struct {
	RuleID  string    `json:"ruleId"`
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

type sarifText struct {
	Text string `json:"text"`
}

func WriteSARIF(writer io.Writer, findings []scan.Finding) error {
	var rules []sarifRule
	var results []sarifResult
	seen := make(map[string]bool)
	for _, finding := range findings {
		coordinate := finding.Package.Ecosystem + " " + finding.Package.Name + "@" + finding.Package.Version
		for _, vuln := range finding.Vulns {
			description := vuln.Summary
			if description == "" {
				description = vuln.ID
			}
			if !seen[vuln.ID] {
				seen[vuln.ID] = true
				rules = append(rules, sarifRule{
					ID:               vuln.ID,
					ShortDescription: sarifText{Text: description},
					Properties:       sarifRuleProps{Severity: strings.ToUpper(vuln.Severity), CVE: vuln.CVE},
				})
			}
			text := fmt.Sprintf("%s: %s", coordinate, description)
			if len(vuln.FixedIn) > 0 {
				text += " (fixed in " + strings.Join(vuln.FixedIn, ", ") + ")"
			}
			results = append(results, sarifResult{
				RuleID:  vuln.ID,
				Level:   sarifLevel(vuln.Severity),
				Message: sarifText{Text: text},
			})
		}
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:           "thicket",
				InformationURI: "https://github.com/fecailabs/thicket",
				Rules:          rules,
			}},
			Results: results,
		}},
	}
	encoder := json.NewEncoder(writer)
	encoder.SetIndent("", "  ")
	return encoder.Encode(log)
}

func sarifLevel(severity string) string {
	switch strings.ToUpper(severity) {
	case "CRITICAL", "HIGH":
		return "error"
	case "MEDIUM", "MODERATE":
		return "warning"
	default:
		return "note"
	}
}
