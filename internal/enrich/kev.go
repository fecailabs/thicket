package enrich

import (
	"context"
	"encoding/json"
	"net/http"
	"time"
)

const kevURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

type KevEntry struct {
	DateAdded string
}

type Kev struct {
	entries map[string]KevEntry
}

type kevDocument struct {
	Vulnerabilities []struct {
		CveID     string `json:"cveID"`
		DateAdded string `json:"dateAdded"`
	} `json:"vulnerabilities"`
}

func LoadKev(ctx context.Context, client *http.Client) *Kev {
	kev := &Kev{entries: make(map[string]KevEntry)}
	data, err := cachedFetch(ctx, client, "kev.json", kevURL, 24*time.Hour)
	if err != nil {
		return kev
	}
	var document kevDocument
	if err := json.Unmarshal(data, &document); err != nil {
		return kev
	}
	for _, item := range document.Vulnerabilities {
		kev.entries[item.CveID] = KevEntry{DateAdded: item.DateAdded}
	}
	return kev
}

func (k *Kev) Lookup(cveID string) (KevEntry, bool) {
	entry, ok := k.entries[cveID]
	return entry, ok
}
