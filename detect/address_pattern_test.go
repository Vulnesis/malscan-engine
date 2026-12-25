package detect

import (
	"slices"
	"testing"
)

func TestHomographHostEndsAtSeparator(t *testing.T) {
	// The first letter is Cyrillic.
	const u = "https://\u0430pple.com"
	for _, line := range []string{"https://x;@\u0430pple.com", "https://x&y@\u0430pple.com", "https://x|y@\u0430pple.com",
		"https://x<@\u0430pple.com", u + ";ls", u + "|sh", u + "&&sh", u + ">out", "https://other-host.app;" + u} {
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
		`https://good-host.app;x@a-host.app/x`:  {"a-host.app", "good-host.app"},
		`https://name:$TOKEN@a-host.app/x`:      {"a-host.app"},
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

// The names on both sides of an "@" are read when a separator stands before it.
func TestNamesOnBothSidesOfAt(t *testing.T) {
	for _, sep := range []string{"|sh;:", ";x", "|x", "&x", ",x", "<x", ">x"} {
		// The first letter of the leading name is Cyrillic.
		line := "curl https://\u0430pple.com" + sep + "@good-host.app"
		var out []Finding
		var mixed, puny bool
		scanLine(line, SurfaceBuild, &out, &mixed, &puny)
		if !mixed {
			t.Errorf("%s: no finding", line)
		}
		domains := extractSourceDomains("source=(https://a-host.app" + sep + "@good-host.app/x)\n")
		if !domains["a-host.app"] || !domains["good-host.app"] {
			t.Errorf("%s: domains %v", sep, domains)
		}
	}
}

// Any character that no host name holds may end a look-alike name before the "@".
func TestLookAlikeBeforeAt(t *testing.T) {
	mixed := func(line string) bool {
		var out []Finding
		var mixed, puny bool
		scanLine(line, SurfaceBuild, &out, &mixed, &puny)
		return mixed
	}
	// The first letter is Cyrillic.
	const name = "https://\u0430pple.com"
	for _, tail := range []string{");:", ")", "}", "};x", `\`, `\;x`, "$x", "${x}", "$(x)", "(", "]", "[", "{", "!", "*", "+",
		"=", "%", "^", "~", ":443)", ":443;x", ":$P", ":$P;x", ":${P}", ":$(P))", ":{p}"} {
		if line := "eval $(curl " + name + tail + "@good-host.app"; !mixed(line) {
			t.Errorf("%s: no finding", line)
		}
	}
	for _, line := range []string{
		"https://apple.com);:@good-host.app",
		"https://\u0438\u043c\u044f:$TOKEN@good-host.app/x",
		"https://${user}:${token}@good-host.app/x",
		"https://good-host.app/\u0430pple.com)@x",
	} {
		if mixed(line) {
			t.Errorf("%s: finding", line)
		}
	}
}
