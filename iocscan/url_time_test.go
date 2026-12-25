package iocscan

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A 256 KB line of listed addresses is read and its time logged. The bound is a ceiling for
// slow and busy machines; it is too wide to tell a walk over every earlier address apart.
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

// The same for bare IPv4 addresses, listed or not, on a 1 MB line.
func TestManyIPv4OnOneLine(t *testing.T) {
	set := NewIndicatorSet()
	for i := 0; i < 2000; i++ {
		set.Add(&Indicator{Type: TypeIPv4, Value: fmt.Sprintf("45.77.%d.%d", i/200, i%200+1)})
	}
	m := NewMatcher(set, 0)
	for _, listed := range []int{0, 2000} {
		var b strings.Builder
		for i := 0; b.Len() < 1<<20; i++ {
			if i < listed {
				fmt.Fprintf(&b, "45.77.%d.%d ", i/200, i%200+1)
			} else {
				b.WriteString("45.78.83.7 ")
			}
		}
		line := b.String()
		start := time.Now()
		got := len(m.matchLine(line, false))
		took := time.Since(start)
		t.Logf("%d listed: %s", listed, took)
		if got != listed {
			t.Errorf("%d of %d matched", got, listed)
		}
		if took > 60*time.Second {
			t.Errorf("%d listed: took %s", listed, took)
		}
	}
}

// Many different listed names on one line with no address and no code around them.
func TestManyNamesOnOneLine(t *testing.T) {
	set := NewIndicatorSet()
	for i := 0; i < 20000; i++ {
		set.Add(&Indicator{Type: TypeDomain, Value: fmt.Sprintf("h%d.app", i)})
	}
	m := NewMatcher(set, 0)
	var b strings.Builder
	n := 0
	for ; b.Len() < 128<<10; n++ {
		fmt.Fprintf(&b, "h%d.app ", n)
	}
	line := b.String()
	start := time.Now()
	got := len(m.matchLine(line, false))
	took := time.Since(start)
	t.Logf("%d names: %s", n, took)
	if got != n {
		t.Errorf("%d of %d matched", got, n)
	}
	if took > 2*time.Second {
		t.Errorf("took %s", took)
	}
}
