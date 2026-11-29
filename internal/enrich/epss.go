package enrich

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const epssEndpoint = "https://api.first.org/data/v1/epss"

const epssBatch = 100

type EpssScore struct {
	Score      float64
	Percentile float64
}

type epssResponse struct {
	Data []struct {
		CVE        string `json:"cve"`
		Epss       string `json:"epss"`
		Percentile string `json:"percentile"`
	} `json:"data"`
}

func FetchEpss(ctx context.Context, client *http.Client, ids []string) map[string]EpssScore {
	scores := make(map[string]EpssScore)
	for start := 0; start < len(ids); start += epssBatch {
		end := start + epssBatch
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[start:end]
		url := fmt.Sprintf("%s?cve=%s&limit=%d", epssEndpoint, strings.Join(chunk, ","), epssBatch)
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			continue
		}
		response, err := client.Do(request)
		if err != nil {
			continue
		}
		body, readErr := io.ReadAll(response.Body)
		response.Body.Close()
		if readErr != nil {
			continue
		}
		var parsed epssResponse
		if json.Unmarshal(body, &parsed) != nil {
			continue
		}
		for _, item := range parsed.Data {
			score, _ := strconv.ParseFloat(item.Epss, 64)
			percentile, _ := strconv.ParseFloat(item.Percentile, 64)
			scores[item.CVE] = EpssScore{Score: score, Percentile: percentile}
		}
	}
	return scores
}
