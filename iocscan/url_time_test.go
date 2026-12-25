package iocscan

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A 256 KB line of listed addresses is read in time that grows with its length. The bound is
// wide, for slow and busy machines: a walk over every earlier address takes far longer.
func TestURLManyAddressesOnOneLine(t *testing.T) {
	set := NewIndicatorSet()
	for i := 0; i < 20000; i++ {
		set.Add(&Indicator{Type: TypeDomain, Value: fmt.Sprintf("h%d.app", i)})
	}
	m := NewMatcher(set, 0)
	for _, sep := range []string{";", " "} {
		var b strings.Builder
		n := 0
		for ; b.Len() < 256<<10; n++ {
			fmt.Fprintf(&b, "http://h%d.app%s", n, sep)
		}
		line := b.String()
		start := time.Now()
		got := len(m.matchLine(line, false))
		took := time.Since(start)
		t.Logf("%q: %d addresses, %s", sep, n, took)
		if got != n {
			t.Errorf("%q: %d of %d matched", sep, got, n)
		}
		if took > 30*time.Second {
			t.Errorf("%q: took %s", sep, took)
		}
	}
}
