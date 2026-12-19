/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/daeuniverse/dae/common/consts"
	D "github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/sirupsen/logrus"
)

func newStrikeTestDialer(t *testing.T, name string, enabled bool) *Dialer {
	t.Helper()
	log := logrus.New()
	log.SetOutput(io.Discard)
	d := NewDialerContext(
		context.Background(),
		direct.SymmetricDirect,
		&GlobalOption{
			Log:           log,
			CheckInterval: time.Minute,
			HealthStrike:  enabled,
		},
		InstanceOption{},
		&Property{Property: D.Property{Name: name}},
	)
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func tcp4DnsType() *NetworkType {
	return &NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4, IsDns: true}
}
func tcp4Type() *NetworkType {
	return &NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_4}
}
func tcp6Type() *NetworkType {
	return &NetworkType{L4Proto: consts.L4ProtoStr_TCP, IpVersion: consts.IpVersionStr_6}
}

func strikePoints(d *Dialer, typ *NetworkType) int {
	d.collectionFineMu.Lock()
	defer d.collectionFineMu.Unlock()
	return d.strikes[typ.Index()].strikePointsLocked(time.Now())
}

var errEof = errors.New("EOF")

// Golden sample 2026-12-19 16:01: DNS forwarding dies, emergency probe
// to a healthy check URL succeeds. Old behavior cleared the traffic
// failure count on probe success; strike judgment must accumulate.
func TestStrike_ProbeSuccessDoesNotClearStrikes(t *testing.T) {
	d := newStrikeTestDialer(t, "strike-node", true)
	typ := tcp4DnsType()
	d.markAvailable(typ, 192*time.Millisecond)

	d.ReportUnavailable(typ, errEof) // DNS failure: 2 points
	if got := strikePoints(d, typ); got != 2 {
		t.Fatalf("after 1 DNS failure points=%d, want 2", got)
	}
	// Emergency probe succeeds (check URL healthy).
	d.markAvailable(tcp4Type(), 192*time.Millisecond)
	if got := strikePoints(d, typ); got != 2 {
		t.Fatalf("probe success cleared strikes: points=%d, want 2", got)
	}
	if !d.MustGetAlive(typ) {
		t.Fatal("bucket should still be alive at 2 points")
	}
	// check_dns_tcp vote supplies the third point: NOT ALIVE, SERVFAIL
	// count stays at the single DNS failure that produced 2 points.
	d.ReportStrikeVote(tcp4Type(), "check-dns-tcp-failure")
	if d.MustGetAlive(typ) {
		t.Fatal("bucket should be NOT ALIVE at 3 points")
	}
}

// Two DNS failures reach threshold with SERVFAIL=2 (acceptance A2).
func TestStrike_TwoDnsFailuresKill(t *testing.T) {
	d := newStrikeTestDialer(t, "strike-node2", true)
	typ := tcp4DnsType()
	d.markAvailable(typ, 200*time.Millisecond)
	d.ReportUnavailable(typ, errEof)
	if !d.MustGetAlive(typ) {
		t.Fatal("alive expected after first DNS failure")
	}
	d.ReportUnavailable(typ, errEof)
	if d.MustGetAlive(typ) {
		t.Fatal("NOT ALIVE expected after second DNS failure (4 points)")
	}
}

// Cooldown: probe success neither revives nor clears; after cooldown
// two consecutive probe successes return the bucket to the pool.
func TestStrike_CooldownGateAndDoubleProbeRevival(t *testing.T) {
	d := newStrikeTestDialer(t, "strike-node3", true)
	typ := tcp4DnsType()
	d.markAvailable(typ, 200*time.Millisecond)
	d.ReportUnavailable(typ, errEof)
	d.ReportUnavailable(typ, errEof)
	if d.MustGetAlive(typ) {
		t.Fatal("setup: bucket should be dead")
	}
	// Emergency probe success during cooldown: no revival.
	d.markAvailable(tcp4Type(), 180*time.Millisecond)
	if d.MustGetAlive(typ) {
		t.Fatal("probe success during cooldown revived bucket")
	}
	// Expire cooldown artificially.
	d.collectionFineMu.Lock()
	d.strikes[typ.Index()].cooldownUntil = time.Now().Add(-time.Second)
	d.collectionFineMu.Unlock()
	// First probe success: still out.
	d.markAvailable(tcp4Type(), 180*time.Millisecond)
	if d.MustGetAlive(typ) {
		t.Fatal("single probe success after cooldown revived bucket")
	}
	// Second consecutive: back in pool, strikes cleared.
	d.markAvailable(tcp4Type(), 180*time.Millisecond)
	if !d.MustGetAlive(typ) {
		t.Fatal("two probe successes after cooldown should revive")
	}
	if got := strikePoints(d, typ); got != 0 {
		t.Fatalf("strikes after revival=%d, want 0", got)
	}
}

// IPv6 noise must never condemn the IPv4 bucket.
func TestStrike_Tcp6Isolation(t *testing.T) {
	d := newStrikeTestDialer(t, "strike-node4", true)
	d.markAvailable(tcp4Type(), 200*time.Millisecond)
	for range 20 {
		d.ReportUnavailable(tcp6Type(), errors.New("dial tcp6: network is unreachable"))
	}
	if !d.MustGetAlive(tcp4Type()) {
		t.Fatal("tcp6 failures condemned tcp4 bucket")
	}
	if got := strikePoints(d, tcp4Type()); got != 0 {
		t.Fatalf("tcp4 points=%d, want 0", got)
	}
}

// Client-initiated disconnect (canceled/closed) is neutral.
func TestStrike_CanceledNeutral(t *testing.T) {
	d := newStrikeTestDialer(t, "strike-node5", true)
	d.markAvailable(tcp4Type(), 200*time.Millisecond)
	for range 5 {
		d.ReportUnavailable(tcp4Type(), net.ErrClosed)
		d.ReportUnavailable(tcp4Type(), context.Canceled)
	}
	if got := strikePoints(d, tcp4Type()); got != 0 {
		t.Fatalf("canceled/closed produced %d points, want 0", got)
	}
	if !d.MustGetAlive(tcp4Type()) {
		t.Fatal("bucket should stay alive")
	}
}

// Window expiry: old points do not accumulate.
func TestStrike_WindowExpiry(t *testing.T) {
	d := newStrikeTestDialer(t, "strike-node6", true)
	typ := tcp4DnsType()
	d.markAvailable(typ, 200*time.Millisecond)
	d.collectionFineMu.Lock()
	d.strikes[typ.Index()].events = []strikeEvent{
		{at: time.Now().Add(-61 * time.Second), points: 2, reason: "dns-forward-failure"},
	}
	d.collectionFineMu.Unlock()
	d.ReportUnavailable(typ, errEof) // fresh 2 points; old expired
	if !d.MustGetAlive(typ) {
		t.Fatal("expired points accumulated into a kill")
	}
	if got := strikePoints(d, typ); got != 2 {
		t.Fatalf("points=%d, want 2", got)
	}
}

// Switch off: upstream behavior restored (probe success clears traffic
// failures, advisory vote is a no-op).
func TestStrike_DisabledRestoresUpstream(t *testing.T) {
	d := newStrikeTestDialer(t, "strike-node7", false)
	typ := tcp4DnsType()
	d.markAvailable(typ, 200*time.Millisecond)
	d.ReportUnavailable(typ, errEof)
	d.ReportStrikeVote(tcp4Type(), "check-dns-tcp-failure")
	d.markAvailable(tcp4Type(), 190*time.Millisecond)
	if !d.MustGetAlive(typ) {
		t.Fatal("disabled: bucket should stay alive")
	}
	if got := d.trafficFailCount[typ.Index()].Load(); got != 0 {
		t.Fatalf("disabled: probe success should clear trafficFailCount, got %d", got)
	}
	if got := strikePoints(d, typ); got != 0 {
		t.Fatalf("disabled: strike points=%d, want 0", got)
	}
}

// Ordinary dial errors weigh 1 point; three in window kill.
func TestStrike_DialErrorsAccumulate(t *testing.T) {
	d := newStrikeTestDialer(t, "strike-node8", true)
	d.markAvailable(tcp4Type(), 200*time.Millisecond)
	d.ReportUnavailable(tcp4Type(), errEof)
	d.ReportUnavailable(tcp4Type(), errEof)
	if !d.MustGetAlive(tcp4Type()) {
		t.Fatal("alive expected at 2 dial-error points")
	}
	d.ReportUnavailable(tcp4Type(), errEof)
	if d.MustGetAlive(tcp4Type()) {
		t.Fatal("NOT ALIVE expected at 3 dial-error points")
	}
}

// Real-traffic success clears accumulated points before threshold.
func TestStrike_TrafficSuccessClears(t *testing.T) {
	d := newStrikeTestDialer(t, "strike-node9", true)
	typ := tcp4DnsType()
	d.markAvailable(typ, 200*time.Millisecond)
	d.ReportUnavailable(typ, errEof)
	d.ReportAvailableTraffic(typ)
	if got := strikePoints(d, typ); got != 0 {
		t.Fatalf("traffic success left %d points, want 0", got)
	}
}

// Structured strike log carries node/network/reason/strikes/cooldown.
func TestStrike_LogFields(t *testing.T) {
	var buf bytes.Buffer
	log := logrus.New()
	log.SetOutput(&buf)
	log.SetFormatter(&logrus.TextFormatter{DisableColors: true})
	d := NewDialerContext(context.Background(), direct.SymmetricDirect,
		&GlobalOption{Log: log, CheckInterval: time.Minute, HealthStrike: true},
		InstanceOption{}, &Property{Property: D.Property{Name: "texas-vless-inner"}})
	t.Cleanup(func() { _ = d.Close() })
	typ := tcp4DnsType()
	d.markAvailable(typ, 200*time.Millisecond)
	d.ReportUnavailable(typ, errEof)
	d.ReportUnavailable(typ, errEof)
	out := buf.String()
	for _, want := range []string{"node=texas-vless-inner", "network=\"tcp4(DNS)\"", "reason=dns-forward-failure", "strikes=", "cooldown=30s", "Health strike threshold reached"} {
		if !strings.Contains(out, want) {
			t.Fatalf("log missing %q:\n%s", want, out)
		}
	}
	t.Logf("sample strike log:\n%s", out)
}

// Penalty-period divert: queries succeed via another leg; the bad
// leg's strikes must not be cleared by the other leg's success, and
// no new SERVFAIL is produced on the bad leg.
func TestStrike_DivertSuccessKeepsBadLegStrikes(t *testing.T) {
	bad := newStrikeTestDialer(t, "bad-leg", true)
	good := newStrikeTestDialer(t, "good-leg", true)
	typ := tcp4DnsType()
	bad.markAvailable(typ, 200*time.Millisecond)
	good.markAvailable(typ, 200*time.Millisecond)
	bad.ReportUnavailable(typ, errEof) // SERVFAIL=1, 2 points
	// Diverted queries succeed on the good leg.
	good.ReportAvailableTraffic(typ)
	good.markAvailable(tcp4Type(), 190*time.Millisecond)
	if got := strikePoints(bad, typ); got != 2 {
		t.Fatalf("divert success cleared bad leg strikes: %d, want 2", got)
	}
	if !bad.MustGetAlive(typ) {
		t.Fatal("bad leg alone at 2 points should stay alive")
	}
	// Vote completes the kill without another SERVFAIL.
	bad.ReportStrikeVote(tcp4Type(), "check-dns-tcp-failure")
	if bad.MustGetAlive(typ) {
		t.Fatal("vote should kill bad leg at 3 points")
	}
	if !good.MustGetAlive(typ) {
		t.Fatal("good leg must stay alive")
	}
}

// Concurrent burst during cooldown must not escalate to max cooldown.
func TestStrike_BurstDoesNotEscalateCooldown(t *testing.T) {
	d := newStrikeTestDialer(t, "burst-node", true)
	typ := tcp4DnsType()
	d.markAvailable(typ, 200*time.Millisecond)
	d.ReportUnavailable(typ, errEof)
	d.ReportUnavailable(typ, errEof) // dead, 30s cooldown
	d.collectionFineMu.Lock()
	until := d.strikes[typ.Index()].cooldownUntil
	level := d.strikes[typ.Index()].cooldownLevel
	d.collectionFineMu.Unlock()
	for range 10 {
		d.ReportUnavailable(tcp4Type(), errEof)
	}
	d.collectionFineMu.Lock()
	defer d.collectionFineMu.Unlock()
	if !d.strikes[typ.Index()].cooldownUntil.Equal(until) {
		t.Fatalf("burst extended cooldown: %v -> %v", until, d.strikes[typ.Index()].cooldownUntil)
	}
	if d.strikes[typ.Index()].cooldownLevel != level {
		t.Fatalf("burst escalated level: %d -> %d", level, d.strikes[typ.Index()].cooldownLevel)
	}
}

// Dying again after serving cooldown and returning to pool escalates.
func TestStrike_RedeathAfterRevivalEscalates(t *testing.T) {
	d := newStrikeTestDialer(t, "redeath-node", true)
	typ := tcp4DnsType()
	d.markAvailable(typ, 200*time.Millisecond)
	d.ReportUnavailable(typ, errEof)
	d.ReportUnavailable(typ, errEof) // dead level 0, 30s
	d.collectionFineMu.Lock()
	d.strikes[typ.Index()].cooldownUntil = time.Now().Add(-time.Second)
	d.collectionFineMu.Unlock()
	d.markAvailable(tcp4Type(), 180*time.Millisecond)
	d.markAvailable(tcp4Type(), 180*time.Millisecond) // revived, level reset
	if !d.MustGetAlive(typ) {
		t.Fatal("setup: should be revived")
	}
	d.ReportUnavailable(typ, errEof)
	d.ReportUnavailable(typ, errEof) // dead again
	d.collectionFineMu.Lock()
	defer d.collectionFineMu.Unlock()
	remain := time.Until(d.strikes[typ.Index()].cooldownUntil)
	if remain <= 55*time.Second || remain > 65*time.Second {
		t.Fatalf("second death cooldown remain=%v, want ~60s (escalated one level)", remain)
	}
}

// Emergency resuscitation probe success during cooldown must not
// revive the bucket (production 2026-12-19 20:13:35 log pair).
func TestStrike_EmergencyProbeDoesNotReviveInCooldown(t *testing.T) {
	d := newStrikeTestDialer(t, "emergency-node", true)
	typ := tcp4DnsType()
	d.markAvailable(typ, 200*time.Millisecond)
	d.ReportUnavailable(typ, errEof)
	d.ReportUnavailable(typ, errEof)
	if d.MustGetAlive(typ) {
		t.Fatal("setup: bucket should be dead")
	}
	opts := &CheckOption{
		networkType: tcp4Type(),
		CheckFunc: func(ctx context.Context, typ *NetworkType) (bool, error) {
			return true, nil
		},
	}
	ok, err := d.check(opts, true, nil)
	if !ok || err != nil {
		t.Fatalf("emergency probe itself should succeed: ok=%v err=%v", ok, err)
	}
	if d.MustGetAlive(tcp4Type()) {
		t.Fatal("emergency probe revived bucket during cooldown")
	}
}
