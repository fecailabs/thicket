package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/fecailabs/thicket/internal/parse"
)

const (
	batchEndpoint = "https://api.osv.dev/v1/querybatch"
	vulnEndpoint  = "https://api.osv.dev/v1/vulns/"
	batchLimit    = 1000
)

type Vuln struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Severity string   `json:"severity,omitempty"`
	CVSS     string   `json:"cvss,omitempty"`
	FixedIn  []string `json:"fixedIn,omitempty"`
	affected []affected
}

type affected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Ranges []struct {
		Events []map[string]string `json:"events"`
	} `json:"ranges"`
}

type Client struct {
	http  *http.Client
	cache map[string]Vuln
	mutex sync.Mutex
}

func NewClient(client *http.Client) *Client {
	return &Client{http: client, cache: make(map[string]Vuln)}
}

func (c *Client) Query(ctx context.Context, packages []parse.Package) ([][]string, error) {
	ids := make([][]string, len(packages))
	for start := 0; start < len(packages); start += batchLimit {
		end := start + batchLimit
		if end > len(packages) {
			end = len(packages)
		}
		chunk := packages[start:end]
		result, err := c.queryChunk(ctx, chunk)
		if err != nil {
			return nil, err
		}
		for index, list := range result {
			ids[start+index] = list
		}
	}
	return ids, nil
}

func (c *Client) queryChunk(ctx context.Context, packages []parse.Package) ([][]string, error) {
	type query struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Version string `json:"version"`
	}
	payload := struct {
		Queries []query `json:"queries"`
	}{}
	for _, pkg := range packages {
		var q query
		q.Package.Name = pkg.Name
		q.Package.Ecosystem = pkg.Ecosystem
		q.Version = pkg.Version
		payload.Queries = append(payload.Queries, q)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, batchEndpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv query failed: %s", response.Status)
	}
	var parsed struct {
		Results []struct {
			Vulns []struct {
				ID string `json:"id"`
			} `json:"vulns"`
		} `json:"results"`
	}
	data, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil, err
	}
	out := make([][]string, len(packages))
	for index, result := range parsed.Results {
		if index >= len(out) {
			break
		}
		for _, vuln := range result.Vulns {
			out[index] = append(out[index], vuln.ID)
		}
	}
	return out, nil
}

func (c *Client) Fetch(ctx context.Context, id string) (Vuln, error) {
	c.mutex.Lock()
	if cached, ok := c.cache[id]; ok {
		c.mutex.Unlock()
		return cached, nil
	}
	c.mutex.Unlock()

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, vulnEndpoint+id, nil)
	if err != nil {
		return Vuln{}, err
	}
	response, err := c.http.Do(request)
	if err != nil {
		return Vuln{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return Vuln{}, fmt.Errorf("osv vuln fetch failed: %s", response.Status)
	}
	data, err := io.ReadAll(response.Body)
	if err != nil {
		return Vuln{}, err
	}
	vuln := convert(data)
	c.mutex.Lock()
	c.cache[id] = vuln
	c.mutex.Unlock()
	return vuln, nil
}

func convert(data []byte) Vuln {
	var raw struct {
		ID       string     `json:"id"`
		Summary  string     `json:"summary"`
		Details  string     `json:"details"`
		Aliases  []string   `json:"aliases"`
		Affected []affected `json:"affected"`
		Severity []struct {
			Type  string `json:"type"`
			Score string `json:"score"`
		} `json:"severity"`
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
	}
	json.Unmarshal(data, &raw)
	vuln := Vuln{
		ID:       raw.ID,
		Aliases:  raw.Aliases,
		Summary:  summaryOf(raw.Summary, raw.Details),
		Severity: raw.DatabaseSpecific.Severity,
		affected: raw.Affected,
	}
	for _, severity := range raw.Severity {
		if severity.Score != "" {
			vuln.CVSS = severity.Score
			break
		}
	}
	return vuln
}

func (v Vuln) FixedFor(name, ecosystem string) []string {
	var fixed []string
	seen := make(map[string]bool)
	for _, entry := range v.affected {
		if !strings.EqualFold(entry.Package.Name, name) || !strings.EqualFold(entry.Package.Ecosystem, ecosystem) {
			continue
		}
		for _, r := range entry.Ranges {
			for _, event := range r.Events {
				if value, ok := event["fixed"]; ok && !seen[value] {
					seen[value] = true
					fixed = append(fixed, value)
				}
			}
		}
	}
	return fixed
}

func summaryOf(summary, details string) string {
	if summary != "" {
		return summary
	}
	for _, line := range bytesLines(details) {
		if line != "" {
			return line
		}
	}
	return ""
}

func bytesLines(text string) []string {
	var out []string
	current := ""
	for _, char := range text {
		if char == '\n' {
			out = append(out, current)
			current = ""
			continue
		}
		current += string(char)
	}
	out = append(out, current)
	return out
}
