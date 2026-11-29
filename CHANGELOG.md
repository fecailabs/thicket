# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0]

### Added
- Dependency vulnerability scanning across npm, Go, PyPI, crates.io, RubyGems and
  Packagist lockfiles, matched against the OSV database.
- Exact fixed-version resolution from OSV affected ranges.
- Enrichment with CISA KEV, FIRST EPSS and Exploit-DB, with risk-based ordering and an
  `--exploited` filter, an `--exit-code` mode and `--no-enrich` / `--no-exploits`
  switches.
- Deduplication of advisories that share a CVE, coloured terminal output and JSON output.
