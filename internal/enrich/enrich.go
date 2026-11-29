package enrich

import (
	"context"
	"net/http"
)

type Options struct {
	KEV      bool
	EPSS     bool
	Exploits bool
}

type Result struct {
	KnownExploited bool
	KevDateAdded   string
	EPSS           float64
	Exploits       []string
}

type Enricher struct {
	kev       *Kev
	exploitdb *ExploitDB
	epss      map[string]EpssScore
}

func New(ctx context.Context, client *http.Client, ids []string, options Options) *Enricher {
	enricher := &Enricher{epss: make(map[string]EpssScore)}
	if options.KEV {
		enricher.kev = LoadKev(ctx, client)
	}
	if options.Exploits {
		enricher.exploitdb = LoadExploitDB(ctx, client)
	}
	if options.EPSS && len(ids) > 0 {
		enricher.epss = FetchEpss(ctx, client, ids)
	}
	return enricher
}

func (e *Enricher) Lookup(cveID string) Result {
	var result Result
	if cveID == "" {
		return result
	}
	if e.kev != nil {
		if entry, ok := e.kev.Lookup(cveID); ok {
			result.KnownExploited = true
			result.KevDateAdded = entry.DateAdded
		}
	}
	if score, ok := e.epss[cveID]; ok {
		result.EPSS = score.Score
	}
	if e.exploitdb != nil {
		result.Exploits = e.exploitdb.Lookup(cveID)
	}
	return result
}
