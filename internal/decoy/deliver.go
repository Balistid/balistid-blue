package decoy

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
)

// queueMax bounds the messages waiting for the phone while ntfy does not answer; the windows bound them otherwise.
const queueMax = 64

var errQueueFull = errors.New("decoy: the queue is full")

// owed is what a message says for one window: its label and how many occurrences.
type owed struct {
	label string
	n     int
}

// outgoing is one message on its way to the phone.
type outgoing struct {
	about          said
	n              int  // more occurrences: after the one it names, or all of them when count
	count          bool // it names no occurrence, only n
	recent, unsent bool
	owes           []owed
	event, title   string // a message of the service itself, which no window owes
	text           string
	verdict        bool // a test's or a failed check's: not sent before a stop, it fails the next daily test
	prio           Priority
	queued         time.Time
	done           []func(ok bool)
	cancel         context.CancelFunc
	preempted      bool
}

// message is m as it leaves: the journal's event, in the words the gates' numbers are counted by, and the phone's
// sentence.
func (m *outgoing) message() Message {
	if m.event != "" {
		return Message{Event: m.event, Title: m.title, Text: m.text, Priority: m.prio}
	}
	events := make([]string, len(m.owes))
	for i, o := range m.owes {
		events[i] = m.eventOf(o.label)
	}
	text := m.about.count(m.n, m.recent, m.unsent)
	if !m.count {
		text = m.about.body(m.n)
	}
	return Message{Event: strings.Join(events, ", "), Title: m.about.title(), Text: text, Priority: m.prio}
}

func (m *outgoing) eventOf(label string) string {
	e := label
	if strings.HasPrefix(label, persistLabel) { // persistence is on trial until its gate (ADR 0094, 0097)
		e = "shadow: " + label
	}
	if !m.count && (m.about.kind == kindPersist || m.about.kind == kindKeyRead) {
		e += " by " + shown(m.about.exe) + " (from " + shown(m.about.parent) + ")"
		if m.about.file != "" {
			e += " " + shown(m.about.file)
		}
	}
	switch m.n {
	case 0:
	case 1:
		e += " 1 more time"
	default:
		e += fmt.Sprintf(" %d more times", m.n)
	}
	return e
}

// enqueue hands m to the delivery. A walk of one program over several decoys that still waits is one message naming
// each.
func (s *service) enqueue(m *outgoing) {
	m.queued = s.c.Now()
	for _, q := range s.queue {
		if q.joins(m) {
			q.about.decoys = append(slices.Clone(q.about.decoys), m.about.decoys...)
			q.about.refused = q.about.refused && m.about.refused // blocked only if every access was (critic F4 on #387)
			q.owes, q.done = append(q.owes, m.owes...), append(q.done, m.done...)
			return
		}
	}
	s.queue = append(s.queue, m)
}

// trim gives up the quietest, newest of the messages over queueMax; each counts as not sent.
func (s *service) trim(ctx context.Context) {
	for len(s.queue) > queueMax {
		last := len(s.queue) - 1
		for i, q := range slices.Backward(s.queue) {
			if q.prio < s.queue[last].prio {
				last = i
			}
		}
		lost := s.queue[last]
		s.queue = slices.Delete(s.queue, last, last+1)
		s.settled(ctx, lost, errQueueFull)
	}
}

// joins reports whether m and o name different decoys one process read: the same program in the same process, by its
// record. A record without a process joins nothing. A reader's label follows from its program, so it is not compared.
func (m *outgoing) joins(o *outgoing) bool {
	single := func(x *outgoing) bool {
		return x.event == "" && !x.count && x.n == 0 && (x.about.kind == kindDecoy || x.about.kind == kindReader)
	}
	a, b := m.about, o.about
	return single(m) && single(o) && a.process != "" && a.process == b.process && a.pair() == b.pair() &&
		!slices.ContainsFunc(a.decoys, func(n int) bool { return slices.Contains(b.decoys, n) })
}

// pump sends the loudest waiting message, the oldest of its priority, when none is under way. Only the send runs
// beside the reader, one at a time; every window, count and cursor stays the reader's. A louder message stops the one
// under way, which waits again: ntfy may then show that one twice, never lose it. So a read of a decoy waits for no
// quieter message, however slowly ntfy answers (Codex on #374 and #378: 63 to 72 s behind a burst).
func (s *service) pump(ctx context.Context) {
	s.pumped = s.c.Now()
	s.trim(ctx)
	if len(s.queue) == 0 {
		return
	}
	best := 0
	for i, q := range s.queue {
		if q.prio > s.queue[best].prio {
			best = i
		}
	}
	if s.flight != nil {
		if s.queue[best].prio > s.flight.prio {
			s.flight.preempted = true
			s.flight.cancel()
		}
		return
	}
	m := s.queue[best]
	s.queue = slices.Delete(s.queue, best, best+1)
	sctx, cancel := context.WithCancel(ctx)
	m.cancel, m.preempted = cancel, false
	s.flight = m
	msg, send, sent := m.message(), s.c.Send, s.sent
	go func() { sent <- send.Send(sctx, msg) }()
}

// landed takes the result of the message under way. One stopped for a louder message or by the service's end waits
// again, first of all, and a cursor written then says what it owes.
func (s *service) landed(ctx context.Context, err error) {
	m := s.flight
	s.flight = nil
	m.cancel()
	if err != nil && (m.preempted || ctx.Err() != nil) {
		slog.InfoContext(ctx, "decoy: message waits again", append(s.attrs(m), "for_a_louder", m.preempted)...)
		s.queue = slices.Insert(s.queue, 0, m)
		s.trim(ctx)
		return
	}
	s.settled(ctx, m, err)
}

// settled logs m's outcome and gives it to the windows m spoke for. A failure fails the next test.
func (s *service) settled(ctx context.Context, m *outgoing, err error) {
	if err != nil {
		s.fails++
		slog.ErrorContext(ctx, "decoy: message not sent", append(s.attrs(m), "err", err)...)
	} else {
		slog.InfoContext(ctx, "decoy: message sent", s.attrs(m)...)
	}
	for _, f := range m.done {
		f(err == nil)
	}
}

// attrs are what the journal says of m at each step.
func (s *service) attrs(m *outgoing) []any {
	msg := m.message()
	return []any{"rule_version", ruleVersion, "event", msg.Event, "priority", int(msg.Priority),
		"waited_ms", s.c.Now().Sub(m.queued).Milliseconds()}
}

// waiting are the messages that have not gone out, the one under way included.
func (s *service) waiting() []*outgoing {
	if s.flight == nil {
		return s.queue
	}
	return append([]*outgoing{s.flight}, s.queue...)
}

// stop ends the send under way and takes its result, sends what waits for Drain more, the loudest first, and says what
// is left to the cursor written after it.
func (s *service) stop(ctx context.Context) {
	if s.flight != nil {
		ended, end := context.WithCancel(ctx)
		end()
		s.flight.cancel()
		s.landed(ended, <-s.sent)
	}
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.c.Drain)
	defer cancel()
	for dctx.Err() == nil && len(s.queue) > 0 {
		s.pump(dctx)
		s.landed(dctx, <-s.sent)
	}
	for _, m := range s.queue {
		slog.WarnContext(ctx, "decoy: message not sent before the stop", s.attrs(m)...)
	}
}
