package dialer

import (
	"testing"
	"time"
)

func TestLatencySampleCap(t *testing.T) {
	ln := NewLatenciesN(10)
	for range 9 {
		ln.AppendLatency(200 * time.Millisecond)
	}
	ln.AppendLatency(3200 * time.Millisecond)
	avg, _ := ln.AvgLatency()
	if avg != 280*time.Millisecond {
		t.Fatalf("avg=%v want 280ms (capped)", avg)
	}
}

// Incumbent latency jump must not lower the tolerance bar: rival
// within tolerance of the pre-jump incumbent does not take over.
func TestToleranceAnchorPreJump(t *testing.T) {
	typ := newTestNetworkType()
	a := newNamedTestDialer(t, "incumbent")
	b := newNamedTestDialer(t, "rival")
	set := NewAliveDialerSet(a.Log, "g", typ, 100*time.Millisecond,
		"min_avg10", []*Dialer{a, b}, []*Annotation{{}, {}}, func(bool) {}, true)
	for _, d := range []*Dialer{a, b} {
		d.RegisterAliveDialerSet(set)
		defer d.UnregisterAliveDialerSet(set)
	}
	a.markAvailable(typ, 100*time.Millisecond)
	set.NotifyLatencyChange(a, true)
	b.markAvailable(typ, 250*time.Millisecond)
	set.NotifyLatencyChange(b, true)
	if got := set.minLatency.dialer; got != a {
		t.Fatalf("setup best=%v want incumbent", got.property.Name)
	}
	// Incumbent avg10 jumps to 500ms; rival 250 is within
	// tolerance of pre-jump 100: 250 > 100-100, anchored
	// gate blocks takeover despite rival now far better.
	for range 9 {
		a.markAvailable(typ, 533*time.Millisecond)
	}
	set.NotifyLatencyChange(a, true)
	if got := set.minLatency.dialer; got != a {
		t.Fatalf("jump lowered bar: best=%v want incumbent held one cycle", got.property.Name)
	}
	// Next cycle anchors at the jumped value; sustained badness flips.
	a.markAvailable(typ, 533*time.Millisecond)
	set.NotifyLatencyChange(a, true)
	if got := set.minLatency.dialer; got != b {
		t.Fatalf("sustained badness: best=%v want rival", got.property.Name)
	}
}
