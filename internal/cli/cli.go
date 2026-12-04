package cli

import (
	"flag"
	"strings"
)

type Config struct {
	Paths         []string
	Timeout       int
	NoEnrich      bool
	NoExploits    bool
	ExploitedOnly bool
	ExitCode      bool
	FailOn        string
	Ignore        string
	Sbom          string
	SbomOut       bool
	JSON          bool
	SARIF         bool
	Output        string
	NoColor       bool
	Quiet         bool
	Version       bool
}

func Parse(args []string) (*Config, error) {
	set := flag.NewFlagSet("thicket", flag.ContinueOnError)
	config := &Config{}
	set.IntVar(&config.Timeout, "timeout", 30, "per-request timeout in seconds")
	set.BoolVar(&config.NoEnrich, "no-enrich", false, "skip KEV, EPSS and exploit enrichment")
	set.BoolVar(&config.NoExploits, "no-exploits", false, "skip the Exploit-DB lookup")
	set.BoolVar(&config.ExploitedOnly, "exploited", false, "only report vulnerabilities that are known-exploited or have a public exploit")
	set.BoolVar(&config.ExitCode, "exit-code", false, "exit non-zero when a known-exploited or critical vulnerability is found")
	set.StringVar(&config.FailOn, "fail-on", "", "exit non-zero when a vulnerability of this severity or higher is found (low, medium, high, critical)")
	set.StringVar(&config.Ignore, "ignore", "", "file of vulnerability IDs, CVEs or package names to suppress")
	set.BoolVar(&config.JSON, "json", false, "write results as JSON")
	set.BoolVar(&config.SARIF, "sarif", false, "write results as SARIF 2.1.0")
	set.StringVar(&config.Sbom, "sbom", "", "scan a CycloneDX SBOM file instead of lockfiles")
	set.BoolVar(&config.SbomOut, "sbom-out", false, "write results as a CycloneDX SBOM")
	set.StringVar(&config.Output, "o", "", "write output to a file")
	set.BoolVar(&config.NoColor, "nc", false, "disable coloured output")
	set.BoolVar(&config.Quiet, "q", false, "suppress the banner")
	set.BoolVar(&config.Version, "version", false, "print the version and exit")

	flagArgs, paths := partition(args)
	if err := set.Parse(flagArgs); err != nil {
		return nil, err
	}
	paths = append(paths, set.Args()...)
	if len(paths) == 0 {
		paths = []string{"."}
	}
	config.Paths = paths
	return config, nil
}

func partition(args []string) ([]string, []string) {
	valueFlags := map[string]bool{"timeout": true, "o": true, "fail-on": true, "ignore": true, "sbom": true}
	var flagArgs []string
	var paths []string
	for index := 0; index < len(args); index++ {
		token := args[index]
		if strings.HasPrefix(token, "-") && token != "-" {
			flagArgs = append(flagArgs, token)
			name := strings.TrimLeft(token, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && index+1 < len(args) {
				index++
				flagArgs = append(flagArgs, args[index])
			}
			continue
		}
		paths = append(paths, token)
	}
	return flagArgs, paths
}
