package parse

import "testing"

func has(packages []Package, ecosystem, name, version string) bool {
	for _, pkg := range packages {
		if pkg.Ecosystem == ecosystem && pkg.Name == name && pkg.Version == version {
			return true
		}
	}
	return false
}

func TestNpmLock(t *testing.T) {
	data := []byte(`{"packages":{"":{"name":"demo","version":"1.0.0"},"node_modules/lodash":{"version":"4.17.11"},"node_modules/@scope/pkg":{"version":"2.0.0"}}}`)
	packages := parseNpmLock("package-lock.json", data)
	if !has(packages, "npm", "lodash", "4.17.11") {
		t.Fatalf("expected lodash, got %+v", packages)
	}
	if !has(packages, "npm", "@scope/pkg", "2.0.0") {
		t.Fatalf("expected scoped package, got %+v", packages)
	}
}

func TestCargoLock(t *testing.T) {
	data := []byte("[[package]]\nname = \"serde\"\nversion = \"1.0.1\"\n\n[[package]]\nname = \"tokio\"\nversion = \"1.2.3\"\n")
	packages := parseCargoLock("Cargo.lock", data)
	if !has(packages, "crates.io", "serde", "1.0.1") || !has(packages, "crates.io", "tokio", "1.2.3") {
		t.Fatalf("unexpected cargo packages: %+v", packages)
	}
}

func TestGoMod(t *testing.T) {
	data := []byte("module example.com/x\n\ngo 1.23\n\nrequire (\n\tgithub.com/foo/bar v1.2.3\n\tgithub.com/baz/qux v0.4.0 // indirect\n)\n")
	packages := parseGoMod("go.mod", data)
	if !has(packages, "Go", "github.com/foo/bar", "1.2.3") {
		t.Fatalf("expected go module, got %+v", packages)
	}
}

func TestRequirements(t *testing.T) {
	data := []byte("# comment\nDjango==2.2.0\nrequests == 2.19.0\nflask>=1.0\n")
	packages := parseRequirements("requirements.txt", data)
	if !has(packages, "PyPI", "Django", "2.2.0") || !has(packages, "PyPI", "requests", "2.19.0") {
		t.Fatalf("unexpected requirements: %+v", packages)
	}
	if has(packages, "PyPI", "flask", "1.0") {
		t.Fatalf("non-pinned requirement should be skipped: %+v", packages)
	}
}
