package decoy

import (
	"fmt"
	"strings"
	"testing"
)

// by is r read by the process pid, exe and uid; any of them empty is left out of the record.
func by(r string, pid int, exe string, uid int) string {
	var f []string
	if pid != 0 {
		f = append(f, fmt.Sprintf(`"pid":%d`, pid))
	}
	if exe != "" {
		f = append(f, fmt.Sprintf(`"exe":%q`, exe))
	}
	if uid != 0 {
		f = append(f, fmt.Sprintf(`"uid":%d`, uid))
	}
	return strings.Replace(r, `"syscall":257,`, `"syscall":257,`+strings.Join(append(f, ""), ","), 1)
}

const portal = "/usr/lib/xdg-desktop-portal-gtk"

// A file dialog's episode, decoys 1 and 2 read twice each by one process, is one message at once and one at the
// window's end, naming the other decoy (4 messages before).
func TestOneReadersEpisodeIsOneWindow(t *testing.T) {
	u := newUnit(t)
	one, two := u.f.st.Decoys[0].Path, u.f.st.Decoys[1].Path
	for range 2 {
		u.record(t, by(opened(t, one, "x"), 4242, portal, 1000))
		u.record(t, by(opened(t, two, "x"), 4242, portal, 1000))
	}
	if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched" + dialogNote}) {
		t.Fatalf("at once: got %q", got)
	}
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched 3 more times, also decoy 2"}) {
		t.Fatalf("the window's end: got %q", got)
	}
}

// Only the same process joins: another pid, exe or uid, a record without them, or the same reader after the window,
// sends at once (the architect's test: reader B inside A's window).
func TestAnotherReaderSendsAtOnce(t *testing.T) {
	for label, second := range map[string]func(string) string{
		"another pid": func(r string) string { return by(r, 4243, portal, 1000) },
		"another exe": func(r string) string { return by(r, 4242, "/usr/bin/cat", 1000) },
		"another uid": func(r string) string { return by(r, 4242, portal, 1001) },
		"no pid":      func(r string) string { return by(r, 0, portal, 1000) },
		"no uid":      func(r string) string { return by(r, 4242, portal, 0) },
	} {
		t.Run(label, func(t *testing.T) {
			u := newUnit(t)
			one, two := u.f.st.Decoys[0].Path, u.f.st.Decoys[1].Path
			u.record(t, by(opened(t, one, "x"), 4242, portal, 1000))
			u.record(t, second(opened(t, two, "x")))
			if got := u.out.take(); len(got) != 2 || !strings.HasPrefix(got[1], "shadow: decoy 2 touched") {
				t.Fatalf("got %q, want decoy 2's own message at once", got)
			}
		})
	}
	t.Run("no reader opens no window", func(t *testing.T) {
		u := newUnit(t)
		one, two := u.f.st.Decoys[0].Path, u.f.st.Decoys[1].Path
		u.record(t, opened(t, one, "x"))
		u.record(t, opened(t, two, "x"))
		if got := u.out.take(); len(got) != 2 {
			t.Fatalf("got %q, want two messages", got)
		}
	})
	t.Run("after the window", func(t *testing.T) {
		u := newUnit(t)
		one, two := u.f.st.Decoys[0].Path, u.f.st.Decoys[1].Path
		u.record(t, by(opened(t, one, "x"), 4242, portal, 1000))
		u.clock.add(wantSpacing)
		u.record(t, by(opened(t, two, "x"), 4242, portal, 1000))
		if got := u.out.take(); len(got) != 2 || !strings.HasPrefix(got[1], "shadow: decoy 2 touched") {
			t.Fatalf("got %q", got)
		}
	})
}

// A joined count whose send fails is sent again at the next tick, still naming the other decoy.
func TestAJoinedCountIsResent(t *testing.T) {
	u := newUnit(t)
	one, two := u.f.st.Decoys[0].Path, u.f.st.Decoys[1].Path
	u.record(t, by(opened(t, one, "x"), 7, "/usr/bin/cat", 1000))
	u.record(t, by(opened(t, two, "x"), 7, "/usr/bin/cat", 1000))
	u.out.take()
	u.clock.add(wantSpacing)
	u.out.fail = true
	u.tick(t)
	u.out.fail = false
	u.clock.add(wantSpacing)
	u.tick(t)
	if got := u.out.take(); !same(got, []string{"shadow: decoy 1 touched 1 more time, also decoy 2"}) {
		t.Fatalf("got %q", got)
	}
}
