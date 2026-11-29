package parse

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Source    string `json:"source"`
}

var parsers = map[string]func(string, []byte) []Package{
	"package-lock.json":  parseNpmLock,
	"yarn.lock":          parseYarnLock,
	"pnpm-lock.yaml":     parsePnpmLock,
	"Cargo.lock":         parseCargoLock,
	"go.mod":             parseGoMod,
	"requirements.txt":   parseRequirements,
	"poetry.lock":        parsePoetryLock,
	"Pipfile.lock":       parsePipfileLock,
	"Gemfile.lock":       parseGemfileLock,
	"composer.lock":      parseComposerLock,
	"gradle.lockfile":    parseGradleLock,
	"pom.xml":            parsePomXml,
	"packages.lock.json": parseNugetLock,
}

func Detect(path string) ([]Package, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if parser, ok := parsers[filepath.Base(path)]; ok {
		return dedupe(parser(path, data)), nil
	}
	return nil, nil
}

func ScanDir(dir string) ([]Package, error) {
	var all []Package
	err := filepath.WalkDir(dir, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if entry.IsDir() {
			name := entry.Name()
			if name == "node_modules" || name == "vendor" || name == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if _, ok := parsers[entry.Name()]; ok {
			packages, _ := Detect(path)
			all = append(all, packages...)
		}
		return nil
	})
	return dedupe(all), err
}

func dedupe(packages []Package) []Package {
	seen := make(map[string]bool)
	out := make([]Package, 0, len(packages))
	for _, pkg := range packages {
		if pkg.Name == "" || pkg.Version == "" {
			continue
		}
		key := pkg.Ecosystem + "|" + pkg.Name + "|" + pkg.Version
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, pkg)
	}
	return out
}

func parseNpmLock(source string, data []byte) []Package {
	var document struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Name    string `json:"name"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if json.Unmarshal(data, &document) != nil {
		return nil
	}
	var out []Package
	for key, entry := range document.Packages {
		if key == "" {
			continue
		}
		name := entry.Name
		if name == "" {
			index := strings.LastIndex(key, "node_modules/")
			if index >= 0 {
				name = key[index+len("node_modules/"):]
			} else {
				name = key
			}
		}
		out = append(out, Package{Ecosystem: "npm", Name: name, Version: entry.Version, Source: source})
	}
	for name, entry := range document.Dependencies {
		out = append(out, Package{Ecosystem: "npm", Name: name, Version: entry.Version, Source: source})
	}
	return out
}

var tomlName = regexp.MustCompile(`^name\s*=\s*"([^"]+)"`)
var tomlVersion = regexp.MustCompile(`^version\s*=\s*"([^"]+)"`)

func parseTomlPackages(source, ecosystem string, data []byte) []Package {
	var out []Package
	var name, version string
	inPackage := false
	flush := func() {
		if inPackage && name != "" && version != "" {
			out = append(out, Package{Ecosystem: ecosystem, Name: name, Version: version, Source: source})
		}
		name, version = "", ""
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "[[package]]" {
			flush()
			inPackage = true
			continue
		}
		if strings.HasPrefix(line, "[") && line != "[[package]]" {
			flush()
			inPackage = false
			continue
		}
		if !inPackage {
			continue
		}
		if match := tomlName.FindStringSubmatch(line); match != nil {
			name = match[1]
		} else if match := tomlVersion.FindStringSubmatch(line); match != nil {
			version = match[1]
		}
	}
	flush()
	return out
}

func parseCargoLock(source string, data []byte) []Package {
	return parseTomlPackages(source, "crates.io", data)
}

func parsePoetryLock(source string, data []byte) []Package {
	return parseTomlPackages(source, "PyPI", data)
}

func parseGoMod(source string, data []byte) []Package {
	var out []Package
	inBlock := false
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "require (") {
			inBlock = true
			continue
		}
		if inBlock && line == ")" {
			inBlock = false
			continue
		}
		fields := strings.Fields(line)
		if inBlock {
			if len(fields) >= 2 {
				out = append(out, Package{Ecosystem: "Go", Name: fields[0], Version: strings.TrimPrefix(fields[1], "v"), Source: source})
			}
			continue
		}
		if len(fields) >= 3 && fields[0] == "require" {
			out = append(out, Package{Ecosystem: "Go", Name: fields[1], Version: strings.TrimPrefix(fields[2], "v"), Source: source})
		}
	}
	return out
}

var requirementLine = regexp.MustCompile(`^([A-Za-z0-9._-]+)\s*==\s*([A-Za-z0-9._-]+)`)

func parseRequirements(source string, data []byte) []Package {
	var out []Package
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if match := requirementLine.FindStringSubmatch(line); match != nil {
			out = append(out, Package{Ecosystem: "PyPI", Name: match[1], Version: match[2], Source: source})
		}
	}
	return out
}

var gemLine = regexp.MustCompile(`^\s{4}([A-Za-z0-9._-]+)\s\(([^)]+)\)`)

func parseGemfileLock(source string, data []byte) []Package {
	var out []Package
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		if match := gemLine.FindStringSubmatch(scanner.Text()); match != nil {
			out = append(out, Package{Ecosystem: "RubyGems", Name: match[1], Version: match[2], Source: source})
		}
	}
	return out
}

func parseComposerLock(source string, data []byte) []Package {
	var document struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
		PackagesDev []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages-dev"`
	}
	if json.Unmarshal(data, &document) != nil {
		return nil
	}
	var out []Package
	for _, group := range [][]struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}{document.Packages, document.PackagesDev} {
		for _, pkg := range group {
			out = append(out, Package{Ecosystem: "Packagist", Name: pkg.Name, Version: strings.TrimPrefix(pkg.Version, "v"), Source: source})
		}
	}
	return out
}

func yarnName(header string) string {
	header = strings.TrimSuffix(strings.TrimSpace(header), ":")
	if comma := strings.Index(header, ","); comma >= 0 {
		header = header[:comma]
	}
	header = strings.Trim(strings.TrimSpace(header), "\"'")
	at := strings.LastIndex(header, "@")
	if at <= 0 {
		return ""
	}
	return header[:at]
}

var yarnVersionLine = regexp.MustCompile(`^version\s*:?\s*"?([^"\s]+)"?`)

func parseYarnLock(source string, data []byte) []Package {
	var out []Package
	var name string
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	for scanner.Scan() {
		raw := scanner.Text()
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(raw, " ") && strings.HasSuffix(line, ":") {
			name = yarnName(line)
			continue
		}
		if name != "" {
			if match := yarnVersionLine.FindStringSubmatch(line); match != nil {
				out = append(out, Package{Ecosystem: "npm", Name: name, Version: match[1], Source: source})
				name = ""
			}
		}
	}
	return out
}

func splitNameVersion(key string) (string, string) {
	key = strings.TrimSuffix(strings.TrimSpace(key), ":")
	if paren := strings.Index(key, "("); paren >= 0 {
		key = key[:paren]
	}
	key = strings.TrimPrefix(key, "/")
	separator := strings.LastIndex(key, "@")
	if separator <= 0 {
		separator = strings.LastIndex(key, "/")
	}
	if separator <= 0 || separator+1 >= len(key) {
		return "", ""
	}
	name := key[:separator]
	version := key[separator+1:]
	if version == "" || version[0] < '0' || version[0] > '9' {
		return "", ""
	}
	return name, version
}

func parsePnpmLock(source string, data []byte) []Package {
	var out []Package
	inPackages := false
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	for scanner.Scan() {
		raw := scanner.Text()
		if len(raw) > 0 && raw[0] != ' ' {
			trimmed := strings.TrimSpace(raw)
			inPackages = trimmed == "packages:" || trimmed == "snapshots:"
			continue
		}
		if !inPackages {
			continue
		}
		line := strings.TrimSpace(raw)
		if !strings.HasSuffix(line, ":") || strings.HasPrefix(line, "#") {
			continue
		}
		name, version := splitNameVersion(line)
		if name != "" {
			out = append(out, Package{Ecosystem: "npm", Name: name, Version: version, Source: source})
		}
	}
	return out
}

func parsePipfileLock(source string, data []byte) []Package {
	var document struct {
		Default map[string]struct {
			Version string `json:"version"`
		} `json:"default"`
		Develop map[string]struct {
			Version string `json:"version"`
		} `json:"develop"`
	}
	if json.Unmarshal(data, &document) != nil {
		return nil
	}
	var out []Package
	for _, group := range []map[string]struct {
		Version string `json:"version"`
	}{document.Default, document.Develop} {
		for name, entry := range group {
			version := strings.TrimPrefix(entry.Version, "==")
			out = append(out, Package{Ecosystem: "PyPI", Name: name, Version: version, Source: source})
		}
	}
	return out
}

func parseGradleLock(source string, data []byte) []Package {
	var out []Package
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "empty=") {
			continue
		}
		coordinate := line
		if equals := strings.Index(coordinate, "="); equals >= 0 {
			coordinate = coordinate[:equals]
		}
		last := strings.LastIndex(coordinate, ":")
		if last <= 0 || last+1 >= len(coordinate) {
			continue
		}
		name := coordinate[:last]
		version := coordinate[last+1:]
		out = append(out, Package{Ecosystem: "Maven", Name: name, Version: version, Source: source})
	}
	return out
}

var pomDependency = regexp.MustCompile(`(?s)<dependency>(.*?)</dependency>`)
var pomGroup = regexp.MustCompile(`<groupId>\s*([^<\s]+)\s*</groupId>`)
var pomArtifact = regexp.MustCompile(`<artifactId>\s*([^<\s]+)\s*</artifactId>`)
var pomVersion = regexp.MustCompile(`<version>\s*([^<\s]+)\s*</version>`)

func parsePomXml(source string, data []byte) []Package {
	var out []Package
	for _, block := range pomDependency.FindAllStringSubmatch(string(data), -1) {
		body := block[1]
		group := pomGroup.FindStringSubmatch(body)
		artifact := pomArtifact.FindStringSubmatch(body)
		version := pomVersion.FindStringSubmatch(body)
		if group == nil || artifact == nil || version == nil {
			continue
		}
		if strings.Contains(version[1], "${") {
			continue
		}
		name := group[1] + ":" + artifact[1]
		out = append(out, Package{Ecosystem: "Maven", Name: name, Version: version[1], Source: source})
	}
	return out
}

func parseNugetLock(source string, data []byte) []Package {
	var document struct {
		Dependencies map[string]map[string]struct {
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if json.Unmarshal(data, &document) != nil {
		return nil
	}
	var out []Package
	for _, framework := range document.Dependencies {
		for name, entry := range framework {
			if entry.Resolved == "" {
				continue
			}
			out = append(out, Package{Ecosystem: "NuGet", Name: name, Version: entry.Resolved, Source: source})
		}
	}
	return out
}
