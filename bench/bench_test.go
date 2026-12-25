// Package bench holds the engine's test bench: harmless cases that must not fire, and checks on the
// rules against lists that are kept outside this repository. Run it with "just bench".
package bench

import (
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/vulnesis/malscan-engine/detect"
	"github.com/vulnesis/malscan-engine/iocscan"
)

const maxKnownFired = 3

type fixture struct {
	Name      string `toml:"name"`
	Ecosystem string `toml:"ecosystem"`
	// Content is the manifest or source text, Install what runs at install.
	Content  string `toml:"content"`
	Install  string `toml:"install"`
	Executes bool   `toml:"executes"`
	// Not lists rules that must not fire on the case, beyond the case not being malicious.
	Not []string `toml:"not"`
	// Indicators are listed hosts and addresses that the text holds and does not contact.
	Indicators []string `toml:"indicators"`
	// Fires says that the case still fires today: a fault that is not fixed yet.
	Fires bool `toml:"fires"`
}

func fixtures(t *testing.T) []fixture {
	t.Helper()
	paths, err := filepath.Glob("fixtures/*.toml")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no fixtures: %v", err)
	}
	var out []fixture
	for _, p := range paths {
		var file struct {
			Case []fixture `toml:"case"`
		}
		meta, err := toml.DecodeFile(p, &file)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if unknown := meta.Undecoded(); len(unknown) > 0 {
			t.Fatalf("%s: unknown keys %v", p, unknown)
		}
		out = append(out, file.Case...)
	}
	return out
}

// detectCase returns every finding on a case.
func detectCase(c fixture) []detect.Finding {
	found := detect.Detect(&detect.PackageContext{
		Name: "x", Ecosystem: c.Ecosystem,
		PkgbuildContent: c.Content, InstallScriptContent: c.Install, PkgbuildExecutes: c.Executes,
	})
	if len(c.Indicators) > 0 {
		set := iocscan.NewIndicatorSet()
		for _, v := range c.Indicators {
			kind := iocscan.TypeDomain
			if _, err := netip.ParseAddr(v); err == nil {
				kind = iocscan.TypeIPv4
			}
			set.Add(&iocscan.Indicator{Type: kind, Value: v})
		}
		m := iocscan.NewMatcher(set, 0)
		// The name decides how the matcher weighs a hit, so it is that of a file that runs.
		for _, text := range []string{c.Content, c.Install} {
			for _, e := range m.MatchText("package/index.js", text) {
				found = append(found, e.ToFinding())
			}
		}
	}
	return found
}

// faults returns what fires on a case.
func faults(c fixture) []string {
	found := detectCase(c)
	var out []string
	if v := detect.CombinedVerdict(found); v.Malicious {
		out = append(out, "malicious: "+strings.Join(v.Reasons, "; "))
	}
	for _, f := range found {
		if f.Class != detect.ClassContext && slices.Contains(c.Not, strings.TrimPrefix(f.ID, "IS-")) {
			out = append(out, f.ID+" on "+f.MatchedLine)
		}
	}
	return out
}

func TestHarmlessCasesDoNotFire(t *testing.T) {
	all, known := fixtures(t), 0
	for _, c := range all {
		got := faults(c)
		switch {
		case c.Fires && len(got) == 0:
			t.Errorf("%s: no longer fires; take out \"fires\" and lower maxKnownFired", c.Name)
		case c.Fires:
			known++
			t.Logf("still fires: %s: %s", c.Name, strings.Join(got, " | "))
		case len(got) > 0:
			t.Errorf("%s: %s", c.Name, strings.Join(got, " | "))
		}
	}
	if known > maxKnownFired {
		t.Errorf("%d cases fire, at most %d may", known, maxKnownFired)
	}
	t.Logf("%d harmless cases, %d still fire", len(all), known)
}

// Whatever still fires, no harmless case may be publishable without review, unless it is a listed fault.
func TestHarmlessCasesAreNotPublished(t *testing.T) {
	for _, c := range fixtures(t) {
		var evidence []detect.Finding
		alone := false
		for _, f := range detect.Evidence(detectCase(c)) {
			evidence = append(evidence, f)
			alone = alone || detect.PublishClass(f.ID) == detect.PublishAlone
		}
		if published := alone; published && !c.Fires {
			t.Errorf("%s: would be published with no review", c.Name)
		} else if published {
			t.Logf("published today: %s", c.Name)
		}
	}
}

// list reads one id per line from a list in $MALSCAN_BENCH_LISTS; "#" starts a comment.
func list(t *testing.T, name string) []string {
	t.Helper()
	dir := os.Getenv("MALSCAN_BENCH_LISTS")
	if dir == "" {
		t.Skip("MALSCAN_BENCH_LISTS is not set")
	}
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for line := range strings.Lines(string(b)) {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return out
}

var idToken = regexp.MustCompile(`[A-Z0-9]+(?:-[A-Z0-9]+)+`)

// namedInTests returns the rule ids that a test or a fixture names. Only the tests that run the
// detectors count.
func namedInTests(t *testing.T) map[string]bool {
	t.Helper()
	named := map[string]bool{}
	err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "frontend" {
				return filepath.SkipDir
			}
			return nil
		}
		slash := filepath.ToSlash(path)
		if !strings.HasSuffix(slash, "_test.go") && !strings.Contains(slash, "bench/fixtures/") &&
			!(strings.HasPrefix(slash, "fixtures/")) {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, id := range idToken.FindAllString(string(b), -1) {
			named[strings.TrimPrefix(id, "IS-")] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return named
}

// matches compares a list with what it should hold now.
func matches(t *testing.T, name string, want []string) {
	t.Helper()
	have := list(t, name)
	for _, id := range want {
		if !slices.Contains(have, id) {
			t.Errorf("%s: %s is new here: give it what the list says is missing", name, id)
		}
	}
	for _, id := range have {
		if !slices.Contains(want, id) {
			t.Errorf("%s: take %s out, it does not belong any more", name, id)
		}
	}
}

func TestRulesThatNoTestNames(t *testing.T) {
	named := namedInTests(t)
	var gaps []string
	for _, id := range detect.RuleIDs() {
		if !named[id] {
			gaps = append(gaps, id)
		}
	}
	slices.Sort(gaps)
	matches(t, "gaps.txt", gaps)
}

func TestRulesThatPublishAlone(t *testing.T) {
	var alone []string
	for _, id := range detect.RuleIDs() {
		if detect.PublishClass(id) == detect.PublishAlone {
			alone = append(alone, id)
		}
	}
	matches(t, "unmeasured.txt", alone)
}

func TestListedRulesAreHeld(t *testing.T) {
	for _, id := range list(t, "noisy.txt") {
		if !slices.Contains(detect.RuleIDs(), id) || detect.PublishClass(id) != detect.PublishHeld {
			t.Errorf("%s: not a rule that is held", id)
		}
	}
}
