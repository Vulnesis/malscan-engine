package detect

import (
	"slices"
	"testing"
)

func TestHomographHostEndsAtSeparator(t *testing.T) {
	// The first letter is Cyrillic.
	const u = "https://\u0430pple.com"
	for _, line := range []string{u + ";ls", u + "|sh", u + "&&sh", u + ">out", "https://other-host.app;" + u} {
		var out []Finding
		var mixed, puny bool
		scanLine(line, SurfaceBuild, &out, &mixed, &puny)
		if !mixed {
			t.Errorf("%s: no finding", line)
		}
	}
}

func TestSourceDomainsEndAtSeparator(t *testing.T) {
	for entry, want := range map[string][]string{
		`https://a-host.app;ls`:                 {"a-host.app"},
		`https://a-host.app|sh`:                 {"a-host.app"},
		`https://a-host.app&&sh`:                {"a-host.app"},
		`https://a-host.app;https://b-host.app`: {"a-host.app", "b-host.app"},
		`https://a-host.app$_path`:              {"a-host.app"},
		`https://a-host.app${pkgver}/x`:         {"a-host.app"},
		`https://a-host.app:$port/x`:            {"a-host.app"},
		`https://a-host.app,https://b-host.app`: {"a-host.app", "b-host.app"},
		`https://$host/x`:                       nil,
		`https://a-host.$tld/x`:                 nil,
		`https://a-host.app$x.other-host.app/y`: nil,
		`https://name:$TOKEN@a-host.app/x`:      nil,
		`https://downloads$n.other-host.app/x`:  nil,
	} {
		var got []string
		for d := range extractSourceDomains("source=(" + entry + ")\n") {
			got = append(got, d)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: domains %q, want %q", entry, got, want)
		}
	}
}
