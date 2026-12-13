package decoy

import (
	"bytes"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"
)

const beat = 15 * time.Minute

// Any positive beat runs a check; zero runs none (the older tests' service).
func TestAnyPositiveBeatRunsACheck(t *testing.T) {
	u := beatUnit(t)
	u.s.c.Beat = time.Nanosecond
	u.clock.add(time.Second)
	u.s.tick(t.Context())
	if u.s.test == nil || !u.s.test.beat {
		t.Fatal("a 1 ns beat started no check")
	}
}

// The beat is a quarter hour, as ADR 0102 says and cmd/balistid-decoy sets: the bound a blind service is found within.
func TestTheBeatIsAQuarterHour(t *testing.T) {
	if BeatEvery != 15*time.Minute {
		t.Fatalf("BeatEvery %v", BeatEvery)
	}
}

// beatUnit is a unit whose service checks itself every beat between the daily tests.
func beatUnit(t *testing.T) *unit {
	t.Helper()
	u := newUnit(t)
	u.s.c.Beat = beat
	u.s = newService(u.s.c)
	return u
}

// runTest ends the test that tick started: the probe's records came during the tick, the wait passes.
func (u *unit) runTest(t *testing.T) []string {
	t.Helper()
	u.clock.add(wantWait)
	u.tick(t)
	return u.out.take()
}

// The service runs the daily test's checks every beat between the daily tests and says nothing when they pass; a gap,
// an unsent message and the restart stay for the daily test to name (ADR 0102). A long jump of the clock starts one
// check, not the ones it skipped (a suspend counts no time on the monotonic clock at all).
func TestTheHeartbeatChecksQuietlyBetweenDailyTests(t *testing.T) {
	u := beatUnit(t)
	u.tick(t)
	u.clock.add(beat - time.Second)
	u.tick(t)
	if len(u.execs) != 0 {
		t.Fatalf("a check before its beat: %q", u.execs)
	}
	u.clock.add(time.Second)
	u.tick(t)
	if len(u.execs) != 1 {
		t.Fatalf("no check at its beat: %q", u.execs)
	}
	if got := u.runTest(t); len(got) != 0 {
		t.Fatalf("a passed check said %q", got)
	}
	u.gap(t, gapSilent, true)
	u.clock.add(beat)
	u.tick(t)
	if got := u.runTest(t); len(got) != 0 || len(u.execs) != 2 {
		t.Fatalf("a check after a gap: %q, %d checks", got, len(u.execs))
	}
	u.clock.add(70 * time.Minute) // to 10:42: one check, not four (the fake clock jumps; a suspend counts no time)
	u.tick(t)
	if got := u.runTest(t); len(got) != 0 || len(u.execs) != 3 {
		t.Fatalf("after a jump: %q, %d checks", got, len(u.execs))
	}
	u.clock.set(at(1, 11, 0, 0))
	u.tick(t)
	got := u.runTest(t)
	if len(got) != 1 || !strings.HasPrefix(got[0], "test failed "+u.execs[3]+" gap: "+gapSilent) || !strings.HasSuffix(got[0], " (restarted)") {
		t.Fatalf("the daily test: %q", got)
	}
}

// A check that fails says so once, by the daily test's event and the title "Watch check FAILED"; the same failure at
// the next beat says nothing, another does, and after a check that passes the same one is said again.
func TestAHeartbeatFailureIsSentOnce(t *testing.T) {
	u := beatUnit(t)
	skip := []int{1}
	u.onExec = func(nonce string) error {
		u.record(t, opened(t, u.f.st.TestPath, nonce))
		u.proofs(t, nonce, skip...)
		return nil
	}
	check := func(label string, want string) {
		t.Helper()
		u.clock.add(beat)
		u.tick(t)
		got := u.runTest(t)
		n := u.execs[len(u.execs)-1]
		switch {
		case want == "" && len(got) != 0:
			t.Fatalf("%s: %q", label, got)
		case want != "" && (len(got) != 1 || got[0] != "test failed "+n+" "+want):
			t.Fatalf("%s: %q, want %q", label, got, want)
		case want != "" && (u.out.last.Title != "Watch check FAILED" || u.out.last.Priority != PriorityDefault ||
			!strings.HasPrefix(u.out.last.Text, "Check "+n[:8]+". Not working: fake keys.")):
			t.Fatalf("%s: title %q, priority %d, text %q", label, u.out.last.Title, u.out.last.Priority, u.out.last.Text)
		}
	}
	check("a failure", "decoy 1 rule not seen")
	check("the same again", "")
	skip = []int{1, 2}
	check("another", "decoy 1 rule not seen, decoy 2 rule not seen")
	skip = nil
	check("a pass", "")
	skip = []int{1, 2}
	check("the same after a pass", "decoy 1 rule not seen, decoy 2 rule not seen")
}

// The daily test runs at its hour as before; a check running then puts it off until the check ends, and a check is
// due a beat after the daily test's start, not sooner.
func TestTheDailyTestWaitsForARunningCheck(t *testing.T) {
	u := beatUnit(t)
	u.clock.set(at(1, 10, 59, 30))
	u.tick(t) // a check, the clock past a beat since the start
	if len(u.execs) != 1 {
		t.Fatalf("checks %q", u.execs)
	}
	u.clock.set(at(1, 11, 0, 0))
	u.tick(t)
	if len(u.execs) != 1 {
		t.Fatalf("the daily test ran over a check: %q", u.execs)
	}
	u.clock.set(at(1, 11, 0, 30))
	u.tick(t) // the check ends
	u.tick(t) // the daily test starts
	if got := u.runTest(t); len(got) != 1 || got[0] != "test passed "+u.execs[1]+" (restarted)" {
		t.Fatalf("the daily test: %q, checks %q", got, u.execs)
	}
	u.clock.add(beat - wantWait - time.Second)
	u.tick(t)
	if len(u.execs) != 2 {
		t.Fatalf("a check sooner than a beat after the daily test: %q", u.execs)
	}
}

// A check's proofs are journal lines below Info, the daily test's at Info: ninety-six checks a day would bury the rest.
func TestAHeartbeatsProofsStayOutOfTheJournal(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	u := beatUnit(t)
	u.clock.add(beat)
	u.tick(t)
	u.runTest(t)
	if n := strings.Count(logs.String(), `"msg":"decoy: rule seen"`) + strings.Count(logs.String(), `"msg":"decoy: test started"`); n != 0 ||
		!strings.Contains(logs.String(), `"msg":"decoy: check passed"`) {
		t.Fatalf("a check logged %d proofs at Info:\n%s", n, logs.String())
	}
	u.clock.set(at(1, 11, 0, 0))
	u.tick(t)
	u.runTest(t)
	if n := strings.Count(logs.String(), `"msg":"decoy: rule seen"`); n != len(u.decoys) || !strings.Contains(logs.String(), `"msg":"decoy: test passed"`) {
		t.Fatalf("the daily test logged %d proofs, want %d, and its pass:\n%s", n, len(u.decoys), logs.String())
	}
	u.onExec = func(nonce string) error { // a check whose decoy 1 proof never comes: its failure is a Warn line
		u.record(t, opened(t, u.f.st.TestPath, nonce))
		u.proofs(t, nonce, 1)
		return nil
	}
	u.clock.add(beat)
	u.tick(t)
	u.runTest(t)
	if !strings.Contains(logs.String(), `"level":"WARN","msg":"decoy: check failed"`) {
		t.Fatalf("a failed check left no Warn line:\n%s", logs.String())
	}
}

// A failure the daily test came between is sent again: a daily test that passed said the service sees, so the same
// failure after it is news (code review on ADR 0102). One the phone never got is sent at the next check, not dropped.
func TestAHeartbeatFailureAfterTheDailyTestOrUnsentIsSentAgain(t *testing.T) {
	u := beatUnit(t)
	var skip []int
	u.onExec = func(nonce string) error {
		u.record(t, opened(t, u.f.st.TestPath, nonce))
		u.proofs(t, nonce, skip...)
		return nil
	}
	check := func(label string, sent bool) {
		t.Helper()
		u.clock.add(beat)
		u.tick(t)
		got := u.runTest(t)
		if want := "test failed " + u.execs[len(u.execs)-1] + " decoy 1 rule not seen"; sent != (len(got) == 1 && got[0] == want) || !sent && len(got) != 0 {
			t.Fatalf("%s: %q", label, got)
		}
	}
	skip = []int{1}
	u.clock.set(at(1, 10, 30, 0))
	check("before the daily test", true)
	skip = nil
	u.clock.set(at(1, 11, 0, 0))
	u.tick(t)
	if got := u.runTest(t); len(got) != 1 || !strings.HasPrefix(got[0], "test passed ") {
		t.Fatalf("the daily test: %q", got)
	}
	skip = []int{1}
	check("after a daily test that passed", true)
	u.out.fail = true
	skip = nil
	check("a pass, the phone away", false)
	skip = []int{1}
	check("a failure the phone never got", false)
	u.out.fail = false
	check("the same at the next check", true)
}

// quietExec makes the probe's records arrive without delivering anything meanwhile, so a message can stay under way.
func (u *unit) quietExec(t *testing.T, skip *[]int) {
	t.Helper()
	u.onExec = func(nonce string) error {
		u.s.record(t.Context(), []byte(opened(t, u.f.st.TestPath, nonce)))
		for _, d := range u.decoys {
			if !slices.Contains(*skip, d.Number) {
				u.s.record(t.Context(), []byte(proof(d, nonce, serviceUID)))
			}
		}
		return nil
	}
}

// A check's failure the phone accepts only after a daily test passed does not keep the next failure quiet: the
// daily test said the service sees, so what fails after it is news (critic F1 on ADR 0102).
func TestALateAcceptedFailureDoesNotSilenceTheNext(t *testing.T) {
	u := beatUnit(t)
	var skip []int
	u.quietExec(t, &skip)
	skip = []int{1}
	u.clock.set(at(1, 10, 59, 30))
	u.s.tick(t.Context()) // a check starts
	u.clock.add(wantWait)
	u.s.tick(t.Context()) // it fails: its message waits for the phone
	u.s.pump(t.Context()) // under way
	skip = nil
	u.clock.add(time.Second)
	u.s.tick(t.Context()) // the daily test starts and its proofs come
	u.s.tick(t.Context()) // and it passes
	if u.s.test != nil {
		t.Fatal("the daily test is still running")
	}
	u.deliver(t) // the phone takes both now
	u.out.take()
	skip = []int{1}
	u.clock.add(beat)
	u.tick(t)
	if got := u.runTest(t); len(got) != 1 || !strings.HasPrefix(got[0], "test failed ") {
		t.Fatalf("the same failure after a daily test that passed: %q", got)
	}
}

// The same holds for a passing check between: a failure accepted after it leaves no memory either.
func TestALateAcceptedFailureAfterAPassingCheckDoesNotSilenceTheNext(t *testing.T) {
	u := beatUnit(t)
	var skip []int
	u.quietExec(t, &skip)
	skip = []int{1}
	u.clock.add(beat)
	u.s.tick(t.Context()) // a check starts
	u.clock.add(wantWait)
	u.s.tick(t.Context()) // it fails: its message waits for the phone
	u.s.pump(t.Context()) // under way
	skip = nil
	u.clock.add(beat)
	u.s.tick(t.Context()) // the next check starts, its proofs come
	u.s.tick(t.Context()) // and it passes
	u.deliver(t)          // the phone takes the failure now
	u.out.take()
	skip = []int{1}
	u.clock.add(beat)
	u.tick(t)
	if got := u.runTest(t); len(got) != 1 || !strings.HasPrefix(got[0], "test failed ") {
		t.Fatalf("the same failure after a check that passed: %q", got)
	}
}

// A check's failure still waiting at a stop is in the cursor, so the next daily test names it unsent (critic F2).
func TestACheckFailureWaitingAtAStopIsOwed(t *testing.T) {
	u := beatUnit(t)
	u.s.c.Cursor = t.TempDir()
	skip := []int{1}
	u.quietExec(t, &skip)
	u.clock.add(beat)
	u.s.tick(t.Context())
	u.clock.add(wantWait)
	u.s.tick(t.Context())
	c := &cursor{SchemaVersion: cursorSchema}
	u.s.keep(t.Context(), nil, c)
	if len(u.s.waiting()) != 1 || !c.Failed {
		t.Fatalf("waiting %d, cursor failed %v", len(u.s.waiting()), c.Failed)
	}
}

// A check's failure still under way when the next check fails the same way is not queued again: the phone may be away
// for longer than a beat, and one fault is one message (Codex MED 7 on 5b20ceb).
func TestAFailureUnderWayIsNotQueuedAgain(t *testing.T) {
	u := beatUnit(t)
	skip := []int{1}
	u.quietExec(t, &skip)
	for range 2 {
		u.clock.add(beat)
		u.s.tick(t.Context()) // a check starts
		u.clock.add(wantWait)
		u.s.tick(t.Context()) // and fails, its message not yet delivered
	}
	if n := len(u.s.waiting()); n != 1 {
		t.Fatalf("%d messages waiting for one fault", n)
	}
}

// A failed send frees the memory only of its own causes: a different failure queued since stays remembered (Codex MED 7).
func TestAFailedSendFreesOnlyItsOwnFailure(t *testing.T) {
	u := beatUnit(t)
	skip := []int{1}
	u.quietExec(t, &skip)
	u.clock.add(beat)
	u.s.tick(t.Context())
	u.clock.add(wantWait)
	u.s.tick(t.Context()) // decoy 1's failure, under way
	first := u.s.waiting()[0]
	skip = []int{2}
	u.clock.add(beat)
	u.s.tick(t.Context())
	u.clock.add(wantWait)
	u.s.tick(t.Context()) // decoy 2's failure, queued too
	for _, done := range first.done {
		done(false) // the first one's send fails
	}
	u.clock.add(beat)
	u.s.tick(t.Context())
	u.clock.add(wantWait)
	u.s.tick(t.Context()) // decoy 2's failure again
	if n := len(u.s.waiting()); n != 2 {
		t.Fatalf("%d messages waiting, want the two failures", n)
	}
}

// Failures A, B, A, then the first A's send fails: the memory is the second A's, which still waits, so a fourth A is not
// queued (critic F7 on #387).
func TestAFailedSendFreesOnlyItsOwnMessage(t *testing.T) {
	u := beatUnit(t)
	var skip []int
	u.quietExec(t, &skip)
	fail := func(n int) *outgoing {
		skip = []int{n}
		u.clock.add(beat)
		u.s.tick(t.Context())
		u.clock.add(wantWait)
		u.s.tick(t.Context())
		w := u.s.waiting()
		return w[len(w)-1]
	}
	first := fail(1)
	fail(2)
	fail(1)
	for _, done := range first.done {
		done(false)
	}
	before := len(u.s.waiting())
	fail(1)
	if n := len(u.s.waiting()); n != before {
		t.Fatalf("%d messages waiting, %d before: the same failure queued again", n, before)
	}
}
