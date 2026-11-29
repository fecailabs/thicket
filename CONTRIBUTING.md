# Contributing

Contributions are welcome. Please open an issue to discuss significant changes before
sending a pull request.

## Development

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

`gofmt -l .` must print nothing and `go vet ./...` must pass before a pull request.

## Structure

- `internal/parse` reads lockfiles into packages, one parser per ecosystem.
- `internal/osv` is the OSV API client and vulnerability model.
- `internal/enrich` adds KEV, EPSS and Exploit-DB signals, cached locally.
- `internal/scan` orchestrates querying, enrichment, deduplication and ordering.

Adding an ecosystem means adding a parser in `internal/parse` keyed by its lockfile name,
with a test covering a small sample. Use the OSV ecosystem identifier (for example `npm`,
`Go`, `PyPI`, `crates.io`, `RubyGems`, `Packagist`).

## Scope

thicket is for authorised security testing and research.
