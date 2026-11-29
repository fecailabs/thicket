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

func TestYarnLock(t *testing.T) {
	data := []byte("\"@babel/code-frame@^7.0.0\", \"@babel/code-frame@^7.10.4\":\n  version \"7.12.11\"\n  resolved \"x\"\n\nchalk@^2.0.0:\n  version \"2.4.2\"\n")
	packages := parseYarnLock("yarn.lock", data)
	if !has(packages, "npm", "@babel/code-frame", "7.12.11") {
		t.Fatalf("expected scoped yarn package, got %+v", packages)
	}
	if !has(packages, "npm", "chalk", "2.4.2") {
		t.Fatalf("expected chalk, got %+v", packages)
	}
}

func TestPnpmLock(t *testing.T) {
	data := []byte("lockfileVersion: '6.0'\n\npackages:\n\n  /@babel/core@7.0.0:\n    resolution: {integrity: x}\n\n  /chalk/2.4.2:\n    resolution: {integrity: y}\n")
	packages := parsePnpmLock("pnpm-lock.yaml", data)
	if !has(packages, "npm", "@babel/core", "7.0.0") || !has(packages, "npm", "chalk", "2.4.2") {
		t.Fatalf("unexpected pnpm packages: %+v", packages)
	}
}

func TestPipfileLock(t *testing.T) {
	data := []byte(`{"default":{"flask":{"version":"==1.1.2"}},"develop":{"pytest":{"version":"==6.2.0"}}}`)
	packages := parsePipfileLock("Pipfile.lock", data)
	if !has(packages, "PyPI", "flask", "1.1.2") || !has(packages, "PyPI", "pytest", "6.2.0") {
		t.Fatalf("unexpected pipfile packages: %+v", packages)
	}
}

func TestGradleLock(t *testing.T) {
	data := []byte("# gradle lockfile\ncom.google.guava:guava:31.1-jre=classpath\norg.slf4j:slf4j-api:1.7.36=classpath\nempty=\n")
	packages := parseGradleLock("gradle.lockfile", data)
	if !has(packages, "Maven", "com.google.guava:guava", "31.1-jre") {
		t.Fatalf("expected guava, got %+v", packages)
	}
}

func TestPomXml(t *testing.T) {
	data := []byte("<project><dependencies><dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency><dependency><groupId>x</groupId><artifactId>y</artifactId><version>${skip}</version></dependency></dependencies></project>")
	packages := parsePomXml("pom.xml", data)
	if !has(packages, "Maven", "org.apache.commons:commons-text", "1.9") {
		t.Fatalf("expected commons-text, got %+v", packages)
	}
	if has(packages, "Maven", "x:y", "${skip}") {
		t.Fatalf("property version should be skipped: %+v", packages)
	}
}

func TestNugetLock(t *testing.T) {
	data := []byte(`{"version":1,"dependencies":{"net6.0":{"Newtonsoft.Json":{"type":"Direct","resolved":"13.0.1"}}}}`)
	packages := parseNugetLock("packages.lock.json", data)
	if !has(packages, "NuGet", "Newtonsoft.Json", "13.0.1") {
		t.Fatalf("expected newtonsoft, got %+v", packages)
	}
}
