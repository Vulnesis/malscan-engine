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

func TestURLEndsAtAmpersand(t *testing.T) {
	m := NewMatcher(boundarySet(), 0)
	for _, line := range []string{
		"curl https://files-c2.app/x.sh&id",
		"curl https://files-c2.app/x.sh&id;ls",
		`start https://files-c2.app/x.sh&calc.exe`,
	} {
		if !matched(m, line, TypeURL, "https://files-c2.app/x.sh") {
			t.Errorf("%s: no match", line)
		}
	}
	// In a query, "&" joins parameters.
	if ev := m.MatchText("a/run.sh", "https://files-c2.app/x.sh?a=1&b=2\n"); len(ev) != 0 {
		t.Errorf("query: matched %s", ev[0].IndicatorValue)
	}
}

// A shell operator ends a query or a fragment: the address after it is read.
func TestURLAfterQuery(t *testing.T) {
	m := NewMatcher(boundarySet(), 0)
	for _, first := range []string{"https://other-host.app/?x=1", "https://other-host.app/#top"} {
		for _, sep := range []string{";", "&&", "|", "|sh;"} {
			line := first + sep + "https://files-c2.app/x.sh"
			if !matched(m, line, TypeURL, "https://files-c2.app/x.sh") {
				t.Errorf("%s: no match", line)
			}
		}
	}
}

// Punctuation and spaces outside ASCII are no part of a host name.
func TestURLEndsOutsideASCII(t *testing.T) {
	m := NewMatcher(boundarySet(), 0)
	for _, tail := range []string{"，", "；", "。", "”", "’", "\u00a0", "，other-host.app", "\u00a0-s"} {
		for _, c := range []struct {
			url   string
			typ   IndicatorType
			value string
		}{
			{"https://listed-c2.app", TypeDomain, "listed-c2.app"},
			{"https://bare-c2.app", TypeURL, "https://bare-c2.app"},
			{"https://files-c2.app/x.sh", TypeURL, "https://files-c2.app/x.sh"},
		} {
			if line := c.url + tail; !matched(m, line, c.typ, c.value) {
				t.Errorf("%q: no %s match for %s", line, c.typ, c.value)
			}
		}
	}
}

func TestURLInternationalNames(t *testing.T) {
	set := NewIndicatorSet()
	// The second name is written with a combining mark.
	names := []string{"bücher-c2.app", "bu\u0308cher-c2.app", "пример-c2.app", "例え-c2.app"}
	for _, n := range names {
		set.Add(&Indicator{Type: TypeDomain, Value: n})
	}
	m := NewMatcher(set, 0)
	for _, n := range names {
		for _, tail := range []string{"", "/x", ";ls", "，"} {
			if line := "https://" + n + tail; !matched(m, line, TypeDomain, n) {
				t.Errorf("%q: no match", line)
			}
		}
		if ev := m.MatchText("a/run.sh", "https://"+n+"é.other-host.app\n"); len(ev) != 0 {
			t.Errorf("%s: longer name matched %s", n, ev[0].IndicatorValue)
		}
	}
}

func TestURLJSONEscaped(t *testing.T) {
	m := NewMatcher(boundarySet(), 0)
	line := `{"u":"https:\/\/files-c2.app\/x.sh","v":"https:\/\/listed-c2.app\/a\n"}`
	if !matched(m, line, TypeURL, "https://files-c2.app/x.sh") || !matched(m, line, TypeDomain, "listed-c2.app") {
		t.Errorf("%s: %v", line, m.MatchText("a/run.json", line))
	}
	for _, e := range m.MatchText("a/run.json", line) {
		if e.IndicatorType == TypeDomain && line[e.ColStart:e.ColEnd] != e.IndicatorValue {
			t.Errorf("column %d reads %q", e.ColStart, line[e.ColStart:e.ColEnd])
		}
	}
}

func TestURLIdeographicStop(t *testing.T) {
	m := NewMatcher(boundarySet(), 0)
	for _, stop := range []string{"\u3002", "\uff0e", "\uff61"} {
		if line := "https://listed-c2" + stop + "app/x"; !matched(m, line, TypeDomain, "listed-c2.app") {
			t.Errorf("%q: no domain match", line)
		}
		if line := "https://files-c2" + stop + "app/x.sh"; !matched(m, line, TypeURL, "https://files-c2.app/x.sh") {
			t.Errorf("%q: no URL match", line)
		}
		// The same mark ends a sentence.
		for _, tail := range []string{stop, stop + "\u7136\u540e"} {
			if line := "https://listed-c2.app" + tail; !matched(m, line, TypeDomain, "listed-c2.app") {
				t.Errorf("%q: no match", line)
			}
		}
	}
}

// Both sides of an "@" are read when a separator stands before it.
func TestURLNamesAroundAt(t *testing.T) {
	m := NewMatcher(boundarySet(), 0)
	for _, sep := range []string{"&", "&&", ",", ";", "|", "|sh;"} {
		for _, c := range []struct {
			line  string
			typ   IndicatorType
			value string
		}{
			{"curl https://listed-c2.app" + sep + "x@good-host.app/x", TypeDomain, "listed-c2.app"},
			{"curl https://bare-c2.app" + sep + "x@good-host.app/x", TypeURL, "https://bare-c2.app"},
			{"curl https://user" + sep + "x@listed-c2.app/x", TypeDomain, "listed-c2.app"},
		} {
			if !matched(m, c.line, c.typ, c.value) {
				t.Errorf("%s: no %s match for %s", c.line, c.typ, c.value)
			}
		}
	}
}
