package iocscan

import "testing"

func boundarySet() *IndicatorSet {
	set := NewIndicatorSet()
	set.AddAll([]*Indicator{
		{Type: TypeDomain, Value: "listed-c2.app"},
		{Type: TypeURL, Value: "https://files-c2.app/x.sh"},
		{Type: TypeURL, Value: "https://bare-c2.app"},
		{Type: TypeURL, Value: "https://files-c2.app/a;b,c&d|e(f$g%20h"},
		{Type: TypeURL, Value: "https://files-c2.app/q?a=1&b=2;c=3,4|5"},
		{Type: TypeIPv4, Value: "45.77.83.7"},
	})
	if set.Len() != 6 {
		panic("indicator dropped")
	}
	return set
}

func matched(m *Matcher, line string, typ IndicatorType, value string) bool {
	for _, e := range m.MatchText("a/run.sh", line+"\n") {
		if e.IndicatorType == typ && e.IndicatorValue == value {
			return true
		}
	}
	return false
}

// A host and an address end at a shell or list separator.
func TestURLEndsAtSeparator(t *testing.T) {
	m := NewMatcher(boundarySet(), 0)
	tails := []string{
		";", "; curl $U", ";curl$IFS-s", ",", ",https://other-host.app", "|sh", "||true", "&", "&&sh", "&>log",
		"${path}", "$path", "$(cmd)", "`cmd`", "%s", "{0}", "(", ")", "[0]", "]", "}", ">out", "<in", `"`, `'`, `\n`,
		"!", "*", "=", "+", "^", ":${PORT}", ":443;", ":;",
	}
	for _, tail := range tails {
		for _, c := range []struct {
			url   string
			typ   IndicatorType
			value string
		}{
			{"https://listed-c2.app", TypeDomain, "listed-c2.app"},
			{"https://bare-c2.app", TypeURL, "https://bare-c2.app"},
			{"https://files-c2.app/x.sh", TypeURL, "https://files-c2.app/x.sh"},
			{"http://45.77.83.7", TypeIPv4, "45.77.83.7"},
		} {
			// A signed number is not an address.
			if c.typ == TypeIPv4 && tail == "+" {
				continue
			}
			// A path goes on through these, and a port belongs to a host.
			if c.value == "https://files-c2.app/x.sh" && pathGoesOn[tail] {
				continue
			}
			if c.value == "https://bare-c2.app" && (tail == ":${PORT}" || tail == ":443;") {
				continue
			}
			line := "U=" + c.url + tail
			if !matched(m, line, c.typ, c.value) {
				t.Errorf("%s: no %s match for %s", line, c.typ, c.value)
			}
		}
	}
}

// A further address or name after a separator is read by itself.
func TestURLListItems(t *testing.T) {
	m := NewMatcher(boundarySet(), 0)
	for _, sep := range []string{";", ",", "|", "&", "&&", " ", "|sh;"} {
		for _, c := range []struct {
			line  string
			typ   IndicatorType
			value string
		}{
			{"https://other-host.app" + sep + "https://listed-c2.app/a", TypeDomain, "listed-c2.app"},
			{"https://other-host.app/p" + sep + "https://listed-c2.app", TypeDomain, "listed-c2.app"},
			{"https://other-host.app" + sep + "https://files-c2.app/x.sh", TypeURL, "https://files-c2.app/x.sh"},
			{"https://other-host.app" + sep + "listed-c2.app", TypeDomain, "listed-c2.app"},
		} {
			if !matched(m, c.line, c.typ, c.value) {
				t.Errorf("%s: no %s match for %s", c.line, c.typ, c.value)
			}
		}
	}
}

// Another host name or another resource is not the listed one, and a listed address that holds
// separator characters is still read whole.
func TestURLBoundaryKeepsNames(t *testing.T) {
	m := NewMatcher(boundarySet(), 0)
	for _, line := range []string{
		"https://listed-c2.app.other-host.app;",
		"https://listed-c2.apps;",
		"https://listed-c2.app-cdn.other-host.app|sh",
		"https://listed-c2.app_x.other-host.app,",
		"https://notlisted-c2.app;",
		"https://listed-c2.app.${REGION}.other-host.app",
		"https://listed-c2.app-$REGION.other-host.app",
		"https://listed-c2.app%2eother-host.app",
		"https://listed-c2.app@other-host.app;",
		"https://files-c2.app/x.shx;",
		"https://files-c2.app/x.sh.sig",
		"https://files-c2.app/x.sh,v",
		"https://files-c2.app/x.sh%20",
		"https://bare-c2.app.other-host.app;",
		"https://other-host.app/?next=a,https://listed-c2.app.other-host.app",
		"http://45.77.83.70;",
		"https://other-host.app/?next=a,https://listed-c2.app",
	} {
		if ev := m.MatchText("a/run.sh", line+"\n"); len(ev) != 0 {
			t.Errorf("%s: matched %s", line, ev[0].IndicatorValue)
		}
	}
	for _, u := range []string{"https://files-c2.app/a;b,c&d|e(f$g%20h", "https://files-c2.app/q?a=1&b=2;c=3,4|5"} {
		for _, tail := range []string{"", ";", " ;", "|sh", "&&sh"} {
			if !matched(m, u+tail, TypeURL, u) {
				t.Errorf("%s%s: no match", u, tail)
			}
		}
	}
}

// Tails after which an address with a path names something else.
var pathGoesOn = map[string]bool{
	"$path": true, "%s": true, "{0}": true, "[0]": true, "!": true, "*": true, "=": true, "+": true, "^": true,
	":${PORT}": true, ":443;": true, ":;": true,
}
