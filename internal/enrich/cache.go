package enrich

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func cacheDir() string {
	base, err := os.UserCacheDir()
	if err != nil {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "crater")
	os.MkdirAll(dir, 0o755)
	return dir
}

func cachedFetch(ctx context.Context, client *http.Client, name, url string, maxAge time.Duration) ([]byte, error) {
	path := filepath.Join(cacheDir(), name)
	if info, err := os.Stat(path); err == nil && time.Since(info.ModTime()) < maxAge {
		if data, readErr := os.ReadFile(path); readErr == nil {
			return data, nil
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(request)
	if err != nil {
		if data, readErr := os.ReadFile(path); readErr == nil {
			return data, nil
		}
		return nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	if response.StatusCode == http.StatusOK {
		os.WriteFile(path, data, 0o644)
	} else if stored, readErr := os.ReadFile(path); readErr == nil {
		return stored, nil
	}
	return data, nil
}
