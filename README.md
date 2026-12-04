# thicket

```
   __  __    _      __        __
  / /_/ /_  (_)____/ /_____  / /_
 / __/ __ \/ / ___/ //_/ _ \/ __/
/ /_/ / / / / /__/ ,< /  __/ /_
\__/_/ /_/_/\___/_/|_|\___/\__/

                   github.com/fecailabs
```

thicket finds known-vulnerable dependencies in a project. It reads lockfiles across
ecosystems, resolves every package and version, and matches them against the Open Source
Vulnerabilities database (OSV), then enriches each finding with the signals that tell you
which ones actually matter: CISA **KEV** (known-exploited), **EPSS** (exploitation
probability), public **exploits** from Exploit-DB, and the exact **fixed versions** to
upgrade to. Written in Go, it ships as one static binary and runs keyless.

## Supported ecosystems

| Lockfile | Ecosystem |
|----------|-----------|
| `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` | npm |
| `go.mod` | Go |
| `requirements.txt`, `poetry.lock`, `Pipfile.lock` | PyPI |
| `Cargo.lock` | crates.io |
| `Gemfile.lock` | RubyGems |
| `composer.lock` | Packagist |
| `pom.xml`, `gradle.lockfile` | Maven |
| `packages.lock.json` | NuGet |

## Installation

Requires Go 1.23 or newer.

```bash
git clone https://github.com/fecailabs/thicket
cd thicket
go build -o thicket .
```

Or:

```bash
go install github.com/fecailabs/thicket@latest
```

## Usage

Scan a project directory (every supported lockfile under it is parsed):

```bash
thicket .
```

Scan a single lockfile:

```bash
thicket path/to/package-lock.json
```

Only vulnerabilities with a public exploit or known to be exploited, as JSON, failing the
command when one is found (useful in CI):

```bash
thicket . --exploited --exit-code -json -o vulns.json
```

Fail CI on any high-or-above vulnerability, suppressing accepted ones, as SARIF:

```bash
thicket . --fail-on high --ignore .thicketignore --sarif -o thicket.sarif
```

## Options

| Option | Description |
|--------|-------------|
| `PATH...` | Files or directories to scan (default: `.`) |
| `--exploited` | Only report vulnerabilities that are known-exploited (KEV) or have a public exploit |
| `--no-exploits` | Skip the Exploit-DB lookup |
| `--no-enrich` | Skip KEV, EPSS and exploit enrichment |
| `--exit-code` | Exit non-zero when a known-exploited or critical vulnerability is found |
| `--fail-on <SEV>` | Exit non-zero when a vulnerability of this severity or higher is found (low, medium, high, critical) |
| `--ignore <FILE>` | File of vulnerability IDs, CVEs or package names to suppress (defaults to `.thicketignore`) |
| `--timeout <SECS>` | Per-request timeout (default: 30) |
| `--sbom <FILE>` | Scan a CycloneDX SBOM's components instead of lockfiles |
| `--sbom-out` | Write results as a CycloneDX SBOM (components + vulnerabilities) |
| `-json` | Write results as JSON |
| `--sarif` | Write results as SARIF 2.1.0 |
| `-o <FILE>` | Write output to a file |
| `-nc` | Disable coloured output |
| `-q` | Suppress the banner |
| `-version` | Print the version and exit |

## Output

Terminal output lists each vulnerable package and, under it, every advisory with its
severity, a `KEV` badge when it is known to be exploited, `exploit:n` when public exploits
exist, `epss:p%` for the exploitation probability, and the versions that fix it. Findings
are ordered by real-world risk: known-exploited first, then exploit-available, then EPSS,
then severity. JSON output is an array of findings, each with the package and its full
enriched advisory list.

## Data sources and accuracy

- **OSV** — the Open Source Vulnerabilities database (aggregates GitHub Advisories,
  ecosystem advisories and more), with precise affected-version ranges.
- **CISA KEV** — the Known Exploited Vulnerabilities catalog.
- **FIRST EPSS** — the Exploit Prediction Scoring System.
- **Exploit-DB** — public exploit references.

Because package ecosystems express affected and fixed versions precisely, dependency
matching is far less prone to false positives than banner or version-string matching.
Enrichment feeds (KEV, Exploit-DB) are cached locally for a day, so repeat runs are fast.

## Legal notice

thicket is intended for authorised security testing and research. Use it on projects you
own or are permitted to assess.

## License

MIT. See [LICENSE](LICENSE).
