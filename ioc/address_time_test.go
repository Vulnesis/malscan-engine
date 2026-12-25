package ioc

import (
	"strings"
	"testing"
	"time"
)

// A 128 KB line is read in time that grows with its length. The bound is wide, for slow and
// busy machines: reading the rest of the line again for each address takes far longer.
func TestExtractIOCsLongLine(t *testing.T) {
	const size = 128 << 10
	for _, unit := range []string{
		"https://a.io,", "https://a.io&", "https://a.io&&", "&&https://a.io?", "https://a.io;",
		"https://a.io|", "https://a.io/", "https://a.io", "a.", "a@", "1",
	} {
		line := strings.Repeat(unit, size/len(unit))
		start := time.Now()
		ExtractIOCs(&RepoData{PkgbuildContent: line})
		took := time.Since(start)
		t.Logf("%q: %s", unit, took)
		if took > 30*time.Second {
			t.Errorf("%q: took %s", unit, took)
		}
	}
}
