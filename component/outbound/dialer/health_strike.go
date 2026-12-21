/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2022-2026, daeuniverse Organization <dae@v2raya.org>
 */

package dialer

import (
	"time"

	"github.com/sirupsen/logrus"
)

// Health strike judgment (family patch, global.health_strike).
//
// Real-traffic failures feed back into selection per (dialer, network
// bucket): DNS forwarding failures weigh 2 points, ordinary proxy dial
// errors and check_dns_tcp probe failures weigh 1 point each. Reaching
// strikeThreshold points inside strikeWindow marks the bucket NOT ALIVE
// and starts an exponential cooldown (30s doubling to a 300s cap).
// During cooldown, probe successes neither revive the bucket nor clear
// strikes; after cooldown, two consecutive probe successes are required
// to return to the pool. Probe success alone never clears accumulated
// strikes — only window expiry, real-traffic success, or pool return
// does. This closes the loop where a failure-triggered emergency probe
// to a healthy check URL erased the traffic failure count before the
// old threshold could ever accumulate.
//
// With health_strike disabled, none of this runs and behavior is exactly
// the upstream probe-driven judgment.

const (
	strikeWindow    = 60 * time.Second
	strikeThreshold = 3
	strikeDnsWeight = 2
	strikeWeight    = 1

	strikeCooldownBase = 30 * time.Second
	strikeCooldownMax  = 300 * time.Second

	strikeRevivalProbeSuccesses = 2
)

type strikeEvent struct {
	at     time.Time
	points int
	reason string
}

type strikeState struct {
	events         []strikeEvent
	cooldownUntil  time.Time
	cooldownLevel  int
	strikeDead     bool
	cooldownServed bool
	probeSuccesses int
}

func (d *Dialer) healthStrikeEnabled() bool {
	return d != nil && d.GlobalOption != nil && d.GlobalOption.HealthStrike
}

// strikePointsLocked prunes expired events and returns the live total.
// Caller holds collectionFineMu.
func (s *strikeState) strikePointsLocked(now time.Time) int {
	cutoff := now.Add(-strikeWindow)
	kept := s.events[:0]
	total := 0
	for _, e := range s.events {
		if e.at.After(cutoff) {
			kept = append(kept, e)
			total += e.points
		}
	}
	s.events = kept
	return total
}

func strikeCooldownForLevel(level int) time.Duration {
	d := strikeCooldownBase << level
	if d > strikeCooldownMax || d <= 0 {
		return strikeCooldownMax
	}
	return d
}

// addStrikeLocked records points and reports whether the bucket must be
// (or stay) NOT ALIVE under strike judgment. Caller holds
// collectionFineMu and performs the alive transition + group update.
func (d *Dialer) addStrikeLocked(idx int, typ *NetworkType, points int, reason string, now time.Time) (dead bool) {
	s := &d.strikes[idx]
	s.events = append(s.events, strikeEvent{at: now, points: points, reason: reason})
	total := s.strikePointsLocked(now)
	s.probeSuccesses = 0
	if total < strikeThreshold {
		d.logStrike(typ, reason, total, 0, "Health strike accumulated")
		return s.strikeDead && now.Before(s.cooldownUntil)
	}
	// Threshold reached: enter cooldown. Repeated hits during an
	// active cooldown (concurrent dial burst) neither escalate the
	// level nor extend the deadline; escalation happens only when
	// the bucket dies again after serving a cooldown.
	if s.strikeDead && now.Before(s.cooldownUntil) {
		d.logStrike(typ, reason, total, time.Until(s.cooldownUntil).Round(time.Second),
			"Health strike hit during cooldown; deadline unchanged")
		return true
	}
	if s.cooldownServed {
		s.cooldownLevel++
		s.cooldownServed = false
	}
	cooldown := strikeCooldownForLevel(s.cooldownLevel)
	s.cooldownUntil = now.Add(cooldown)
	s.strikeDead = true
	d.logStrike(typ, reason, total, cooldown, "Health strike threshold reached; bucket NOT ALIVE in cooldown")
	return true
}

func (d *Dialer) logStrike(typ *NetworkType, reason string, points int, cooldown time.Duration, msg string) {
	if d.Log == nil {
		return
	}
	fields := logrus.Fields{
		"network": typ.String(),
		"node":    d.property.Name,
		"reason":  reason,
		"strikes": points,
	}
	if cooldown > 0 {
		fields["cooldown"] = cooldown.String()
	}
	if typ.IpVersion == "6" && cooldown == 0 {
		d.Log.WithFields(fields).Debugln(msg)
		return
	}
	d.Log.WithFields(fields).Infoln(msg)
}

// strikeGateProbeSuccessLocked decides what a successful probe may do.
// Returns revive=true when the bucket may become ALIVE now. During
// cooldown, and for the first success after a strike death, the probe
// success is recorded but does not revive. Caller holds
// collectionFineMu.
func (d *Dialer) strikeGateProbeSuccessLocked(idx int, typ *NetworkType, now time.Time) (revive bool) {
	s := &d.strikes[idx]
	if !s.strikeDead {
		return true
	}
	if now.Before(s.cooldownUntil) {
		d.logStrike(typ, "probe-success-in-cooldown", s.strikePointsLocked(now),
			time.Until(s.cooldownUntil).Round(time.Second),
			"Health strike revival rejected during cooldown")
		return false
	}
	s.probeSuccesses++
	if s.probeSuccesses < strikeRevivalProbeSuccesses {
		d.logStrike(typ, "probe-success-after-cooldown", s.strikePointsLocked(now), 0,
			"Health strike revival pending second consecutive probe success")
		return false
	}
	// Return to pool: strikes reset. Cooldown level persists so a
	// bucket that dies again after revival escalates one level.
	s.events = nil
	s.cooldownUntil = time.Time{}
	s.strikeDead = false
	s.cooldownServed = true
	s.probeSuccesses = 0
	d.logStrike(typ, "revived", 0, 0, "Health strike cooldown over; bucket returned to pool")
	return true
}

// clearStrikesOnTrafficSuccessLocked lets real-traffic success erase
// accumulated points (but never shortens an active cooldown).
// Caller holds collectionFineMu.
func (d *Dialer) clearStrikesOnTrafficSuccessLocked(idx int) {
	s := &d.strikes[idx]
	if !s.strikeDead {
		s.events = nil
	}
}

// ReportStrikeVote feeds one strike point from an advisory probe
// (check_dns_tcp) failure into the bucket without racing the ordinary
// probe's alive marking: it only accumulates points, and the bucket
// dies through the same threshold path as traffic failures.
func (d *Dialer) ReportStrikeVote(typ *NetworkType, reason string) {
	if !d.healthStrikeEnabled() {
		return
	}
	d.collectionFineMu.Lock()
	idx := typ.Index()
	collection := d.collections[idx]
	dead := d.addStrikeLocked(idx, typ, strikeWeight, reason, time.Now())
	wasAlive := collection.Alive.Load()
	alive := wasAlive && !dead
	if dead {
		collection.Alive.Store(false)
	}
	update := collectionUpdate{
		alive:             alive,
		movingAverage:     collection.MovingAverage,
		aliveDialerGroups: d.snapshotAliveDialerGroupsLocked(collection),
	}
	d.attachBorrowedUdpFanOutLocked(typ, &update)
	d.collectionFineMu.Unlock()

	if wasAlive && !alive {
		d.notifyAliveTransition(typ, false)
		d.NotifyHealthCheckResult(typ, false, false)
	}
	d.informDialerGroupUpdate(update)
}
