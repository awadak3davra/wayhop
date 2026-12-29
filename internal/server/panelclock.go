package server

import (
	"log"
	"time"
)

// A router without a battery for its clock starts with an old date and gets the right one from the internet
// a minute later. A certificate asked for in that minute fails (Let's Encrypt's own is "not yet valid"), and
// one that ran out while the router was off does not look due: both then waited an hour, with the clock
// right for all but the first minute of it. So a clock that was set starts a round.

// panelClockStep is how far the clock has to be set at once for that.
const panelClockStep = time.Hour

var panelSteadyFrom = time.Now()

// steadyNow is a clock nobody sets.
func (p *panelACME) steadyNow() time.Duration {
	if p.steady != nil {
		return p.steady()
	}
	return time.Since(panelSteadyFrom)
}

// clockWasSet reports whether the router's clock was set since markClock. Only the loop calls either.
func (p *panelACME) clockWasSet() bool {
	if p.markWall.IsZero() {
		return false
	}
	step := p.clock().Round(0).Sub(p.markWall) - (p.steadyNow() - p.markSteady)
	return step.Abs() >= panelClockStep
}

// markClock notes the clock before a round. What an earlier round failed on by a clock that was set since
// says nothing now, so its wait is dropped: once a day at most, or a clock set back and forth would spend
// Let's Encrypt's five certificates a week.
func (p *panelACME) markClock() {
	set, steady := p.clockWasSet(), p.steadyNow()
	p.markWall, p.markSteady = p.clock().Round(0), steady
	if !set {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.clockRetried && steady-p.clockRetry < panelACMEMaxWait {
		return
	}
	p.clockRetried, p.clockRetry = true, steady
	if !p.nextAttempt.IsZero() {
		log.Printf("panel HTTPS: the router's clock was set to %s, looking at the certificate again", p.markWall.UTC().Format(time.DateTime))
	}
	p.failures, p.nextAttempt, p.lastError = 0, time.Time{}, ""
}
