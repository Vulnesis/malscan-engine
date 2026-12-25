package iocscan

import (
	"testing"

	"github.com/vulnesis/malscan-engine/detect"
)

// Under MatchMarked, the member a line belongs to comes from the headers of the scan's marker.
func TestMatchMarkedReadsOnlyItsOwnHeaders(t *testing.T) {
	set := NewIndicatorSet()
	set.Add(&Indicator{Type: TypeDomain, Value: "qzv-inert-indicator.net"})
	m := NewMatcher(set, 0)
	mark := detect.MarkerFromSHA256([32]byte{1})
	run := "fetch(\"https://qzv-inert-indicator.net/x\")\n"

	ev := m.MatchMarked("x/index.js", mark.Header("//", "x/a.js")+"\n// ==== tests/b.js ====\n"+run, mark)
	if len(ev) != 1 || ev[0].Class == detect.ClassContext || ev[0].LineNumber != 3 {
		t.Fatalf("member of the marked header: %+v", ev)
	}
	ev = m.MatchMarked("x/index.js", mark.Header("//", "tests/b.js")+"\n"+run, mark)
	if len(ev) != 1 || ev[0].Class != detect.ClassContext {
		t.Fatalf("marked test member: %+v", ev)
	}
}
