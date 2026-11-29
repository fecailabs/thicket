package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/fecailabs/thicket/internal/banner"
	"github.com/fecailabs/thicket/internal/cli"
	"github.com/fecailabs/thicket/internal/enrich"
	"github.com/fecailabs/thicket/internal/osv"
	"github.com/fecailabs/thicket/internal/output"
	"github.com/fecailabs/thicket/internal/parse"
	"github.com/fecailabs/thicket/internal/scan"
)

const version = "0.1.0"

func main() {
	config, err := cli.Parse(os.Args[1:])
	if err != nil {
		os.Exit(2)
	}

	if config.Version {
		fmt.Println(version)
		return
	}

	color := !config.NoColor && os.Getenv("NO_COLOR") == ""
	if !config.Quiet {
		fmt.Fprintln(os.Stderr, banner.Render(version, color))
	}

	packages := collect(config.Paths)
	if len(packages) == 0 {
		fmt.Fprintln(os.Stderr, "error: no supported lockfile found")
		os.Exit(2)
	}
	if !config.Quiet {
		fmt.Fprintf(os.Stderr, "[*] %d packages across the resolved lockfiles\n", len(packages))
	}

	ctx := context.Background()
	timeout := time.Duration(config.Timeout) * time.Second
	httpClient := &http.Client{Timeout: timeout}
	findings, err := scan.Run(ctx, osv.NewClient(httpClient), packages)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	if !config.NoEnrich {
		enricher := enrich.New(ctx, httpClient, scan.CollectCVEs(findings), enrich.Options{
			KEV:      true,
			EPSS:     true,
			Exploits: !config.NoExploits,
		})
		for findingIndex := range findings {
			for vulnIndex := range findings[findingIndex].Vulns {
				vuln := &findings[findingIndex].Vulns[vulnIndex]
				result := enricher.Lookup(vuln.CVE)
				vuln.KnownExploited = result.KnownExploited
				vuln.KevDateAdded = result.KevDateAdded
				vuln.EPSS = result.EPSS
				vuln.Exploits = result.Exploits
			}
		}
		scan.Prioritize(findings)
	}
	if config.ExploitedOnly {
		findings = scan.FilterExploited(findings)
	}

	writer := os.Stdout
	if config.Output != "" {
		file, createErr := os.Create(config.Output)
		if createErr != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", createErr)
			os.Exit(1)
		}
		defer file.Close()
		writer = file
	}

	if config.JSON {
		if writeErr := output.WriteJSON(writer, findings); writeErr != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", writeErr)
			os.Exit(1)
		}
	} else {
		output.PrintNormal(writer, findings, color && config.Output == "")
	}

	if config.ExitCode && scan.HasActionable(findings) {
		os.Exit(2)
	}
}

func collect(paths []string) []parse.Package {
	seen := make(map[string]bool)
	var all []parse.Package
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		var packages []parse.Package
		if info.IsDir() {
			packages, _ = parse.ScanDir(path)
		} else {
			packages, _ = parse.Detect(path)
		}
		for _, pkg := range packages {
			key := pkg.Ecosystem + "|" + pkg.Name + "|" + pkg.Version
			if !seen[key] {
				seen[key] = true
				all = append(all, pkg)
			}
		}
	}
	return all
}
