package decoy

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/Balistid/balistid-blue/internal/rawrecord"
)

// seen collects what one poll handed out.
type seen struct {
	lines, gaps []string
	n           int
}

func pollOnce(t *testing.T, fl *follower) seen {
	t.Helper()
	var s seen
	n, err := fl.poll(t.Context(), func(l []byte) { s.lines = append(s.lines, string(l)) }, func(c string) { s.gaps = append(s.gaps, c) })
	s.n = n
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func appendTo(t *testing.T, p, data string) {
	t.Helper()
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640) //nolint:gosec // the test's temp dir
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() //nolint:errcheck // checked by the write
	if _, err := f.WriteString(data); err != nil {
		t.Fatal(err)
	}
}

func rename(t *testing.T, from, to string) {
	t.Helper()
	if err := os.Rename(from, to); err != nil {
		t.Fatal(err)
	}
}

func openAt(t *testing.T, p string) *follower {
	t.Helper()
	fl, err := openFollower(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(fl.close)
	return fl
}

func same(a, b []string) bool { return strings.Join(a, "\x00") == strings.Join(b, "\x00") }

func TestFollowerStartsAtTheEnd(t *testing.T) {
	f := newFixture(t)
	appendTo(t, f.log, "old balistid-decoy\nhalf of a balis")
	fl := openAt(t, f.log)
	if s := pollOnce(t, fl); len(s.lines)+len(s.gaps)+s.n != 0 {
		t.Fatalf("read before the start: %+v", s)
	}
	appendTo(t, f.log, "tid-decoy line\nnew one\nhalf")
	if s := pollOnce(t, fl); !same(s.lines, []string{"new one"}) || s.gaps != nil || s.n != 27 {
		t.Fatalf("got %+v", s)
	}
	appendTo(t, f.log, " two\n\n")
	if s := pollOnce(t, fl); !same(s.lines, []string{"half two", ""}) {
		t.Fatalf("got %+v", s)
	}
}

func TestFollowerStartsOnAWholeLine(t *testing.T) {
	f := newFixture(t)
	appendTo(t, f.log, "old\n")
	fl := openAt(t, f.log)
	appendTo(t, f.log, "first\n")
	if s := pollOnce(t, fl); !same(s.lines, []string{"first"}) {
		t.Fatalf("got %+v", s)
	}
}

func TestFollowerOverlongLines(t *testing.T) {
	f := newFixture(t)
	fl := openAt(t, f.log)
	long := strings.Repeat("x", maxLine)
	appendTo(t, f.log, long+"\n")
	if s := pollOnce(t, fl); len(s.lines) != 1 || len(s.lines[0]) != maxLine || s.gaps != nil {
		t.Fatalf("a line of exactly the cap: %d lines, gaps %v", len(s.lines), s.gaps)
	}
	appendTo(t, f.log, long+"y\nshort\n")
	if s := pollOnce(t, fl); !same(s.lines, []string{"short"}) || s.gaps != nil {
		t.Fatalf("an overlong line without the marker: %+v", s.gaps)
	}
	appendTo(t, f.log, string(marker)+long+"\nafter\n")
	if s := pollOnce(t, fl); !same(s.lines, []string{"after"}) || !same(s.gaps, []string{gapOverlong}) {
		t.Fatalf("the marker at the head: %+v", s.gaps)
	}
	// Past the cap, the marker across a read's boundary: the line starts at a chunk's start.
	at := maxLine + 3*readChunk - 5
	appendTo(t, f.log, strings.Repeat("x", at)+string(marker)+strings.Repeat("x", readChunk)+"\n")
	if s := pollOnce(t, fl); s.lines != nil || !same(s.gaps, []string{gapOverlong}) {
		t.Fatalf("the marker across two reads: %+v", s.gaps)
	}
}

func TestFollowerAcrossRotation(t *testing.T) {
	f := newFixture(t)
	fl := openAt(t, f.log)
	appendTo(t, f.log, "a\n")
	old, err := os.OpenFile(f.log, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close() //nolint:errcheck // test file
	rename(t, f.log, f.log+".1")
	if s := pollOnce(t, fl); !same(s.lines, []string{"a"}) || s.gaps != nil {
		t.Fatalf("before the new file: %+v", s)
	}
	if _, err := old.WriteString("b\n"); err != nil {
		t.Fatal(err)
	}
	appendTo(t, f.log, "c\n")
	if s := pollOnce(t, fl); !same(s.lines, []string{"b", "c"}) || s.gaps != nil || s.n != 4 { // both files' bytes
		t.Fatalf("across the rename: %+v", s)
	}
	appendTo(t, f.log, "d\n")
	if s := pollOnce(t, fl); !same(s.lines, []string{"d"}) || s.gaps != nil {
		t.Fatalf("after: %+v", s)
	}
}

// A second rotation during the handoff, at each of its steps: generation B is read, or its loss is a gap.
func TestFollowerSecondRotationDuringTheHandoff(t *testing.T) {
	for _, step := range []string{"opened", "checked"} {
		t.Run(step, func(t *testing.T) {
			f := newFixture(t)
			fl := openAt(t, f.log)
			appendTo(t, f.log, "a\n")
			rename(t, f.log, f.log+".1")
			appendTo(t, f.log, "b\n")
			fl.step = func(at string) {
				if at != step {
					return
				}
				fl.step = nil
				rename(t, f.log+".1", f.log+".2")
				rename(t, f.log, f.log+".1")
				appendTo(t, f.log, "c\n")
			}
			var all seen
			for range 3 {
				s := pollOnce(t, fl)
				all.lines, all.gaps = append(all.lines, s.lines...), append(all.gaps, s.gaps...)
			}
			if fl.step != nil {
				t.Fatalf("the handoff has no step %q", step)
			}
			if !slices.Contains(all.lines, "b") && !slices.Contains(all.gaps, gapSkipped) {
				t.Fatalf("generation B lost without a gap: lines %q, gaps %q", all.lines, all.gaps)
			}
			if !slices.Contains(all.lines, "a") || !slices.Contains(all.lines, "c") {
				t.Fatalf("lines %q", all.lines)
			}
		})
	}
}

// A second rotation caught between Laurel's rename and its create: audit.log is absent when the handoff opens it.
// The old file stays followed and the handoff is retried; generation B is read, or its loss is a gap.
func TestFollowerRenameIntervalDuringTheHandoff(t *testing.T) {
	f := newFixture(t)
	fl := openAt(t, f.log)
	appendTo(t, f.log, "a\n")
	rename(t, f.log, f.log+".1")
	appendTo(t, f.log, "b\n")
	fl.step = func(at string) {
		if at == "seen" {
			fl.step = nil
			rename(t, f.log+".1", f.log+".2")
			rename(t, f.log, f.log+".1")
		}
	}
	var all seen
	collect := func() {
		s := pollOnce(t, fl)
		all.lines, all.gaps, all.n = append(all.lines, s.lines...), append(all.gaps, s.gaps...), all.n+s.n
	}
	collect()
	if fl.step != nil {
		t.Fatal("the handoff has no step \"seen\"")
	}
	if all.n != 2 {
		t.Fatalf("the old file's bytes not counted: %d", all.n)
	}
	appendTo(t, f.log, "c\n")
	collect()
	collect()
	if !slices.Contains(all.lines, "b") && !slices.Contains(all.gaps, gapSkipped) {
		t.Fatalf("generation B lost without a gap: lines %q, gaps %q", all.lines, all.gaps)
	}
	if !slices.Contains(all.lines, "a") || !slices.Contains(all.lines, "c") {
		t.Fatalf("lines %q", all.lines)
	}
}

func TestFollowerSkippedGeneration(t *testing.T) {
	f := newFixture(t)
	fl := openAt(t, f.log)
	rename(t, f.log, f.log+".1")
	appendTo(t, f.log, "unread\n")
	rename(t, f.log+".1", f.log+".2")
	rename(t, f.log, f.log+".1")
	appendTo(t, f.log, "e\n")
	if s := pollOnce(t, fl); !same(s.lines, []string{"e"}) || !same(s.gaps, []string{gapSkipped}) {
		t.Fatalf("got %+v", s)
	}
}

func TestFollowerCutLineAtRotation(t *testing.T) {
	f := newFixture(t)
	fl := openAt(t, f.log)
	appendTo(t, f.log, "no newline")
	rename(t, f.log, f.log+".1")
	appendTo(t, f.log, "f\n")
	if s := pollOnce(t, fl); !same(s.lines, []string{"f"}) || s.gaps != nil {
		t.Fatalf("a cut line without the marker: %+v", s)
	}
	appendTo(t, f.log, `{"key":"balistid-decoy","PA`)
	rename(t, f.log, f.log+".1")
	appendTo(t, f.log, "TH\ng\n")
	if s := pollOnce(t, fl); !same(s.lines, []string{"TH", "g"}) || !same(s.gaps, []string{gapCut}) {
		t.Fatalf("a cut line with the marker: %+v", s)
	}
}

func TestFollowerRefuses(t *testing.T) {
	f := newFixture(t)
	if err := os.Symlink(f.log, f.log+".link"); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{f.log + ".missing", f.log + ".link", f.dir} {
		if _, err := openFollower(p); err == nil {
			t.Errorf("%s opened", p)
		} else if strings.Contains(err.Error(), f.dir) {
			t.Errorf("the error names a path: %v", err)
		}
	}
	fl := openAt(t, f.log)
	rename(t, f.log, f.log+".1")
	if err := os.Mkdir(f.log, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := fl.poll(t.Context(), func([]byte) {}, func(string) {})
	if err == nil || strings.Contains(err.Error(), f.dir) {
		t.Fatalf("a directory in Laurel's place: %v", err)
	}
}

func TestFollowerRefusesWithTheCause(t *testing.T) {
	f := newFixture(t)
	if err := os.Symlink(f.log, f.log+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := openFollower(f.log + ".missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a missing file: %v", err)
	}
	if _, err := openFollower(f.log + ".link"); !errors.Is(err, syscall.ELOOP) {
		t.Errorf("a symlink: %v", err)
	}
	if _, err := openFollower(f.dir); err == nil || err.Error() != "decoy: laurel's file is not a regular file" {
		t.Errorf("a directory: %v", err)
	}
	fl := openAt(t, f.log)
	rename(t, f.log, f.log+".1")
	if err := os.Symlink(f.log+".1", f.log); err != nil {
		t.Fatal(err)
	}
	if _, err := fl.poll(t.Context(), func([]byte) {}, func(string) {}); !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("a symlink in Laurel's place: %v", err)
	}
}

func TestFollowerStopsWithItsContext(t *testing.T) {
	f := newFixture(t)
	fl := openAt(t, f.log)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := fl.poll(ctx, func([]byte) {}, func(string) {}); !errors.Is(err, context.Canceled) {
		t.Fatalf("poll after its context ended: %v", err)
	}
}

// Without a rotation, and while audit.log is missing, poll begins no handoff.
func TestFollowerBeginsAHandoffOnlyForANewFile(t *testing.T) {
	f := newFixture(t)
	fl := openAt(t, f.log)
	var steps []string
	fl.step = func(at string) { steps = append(steps, at) }
	pollOnce(t, fl)
	rename(t, f.log, f.log+".1")
	pollOnce(t, fl)
	if steps != nil {
		t.Fatalf("steps %q", steps)
	}
}

// What the old file gets during the handoff is read and counted; a handoff its context ends stays on the old file,
// so the next poll reads the rest and then the new one.
func TestFollowerHandoffCountsAndResumes(t *testing.T) {
	f := newFixture(t)
	for i, want := range [][]string{{"b", "c"}, {"d", "e"}} {
		fl := openAt(t, f.log)
		old, err := os.OpenFile(f.log, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer old.Close() //nolint:errcheck // test file
		rename(t, f.log, f.log+".1")
		appendTo(t, f.log, want[1]+"\n")
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		fl.step = func(at string) {
			if at == "checked" {
				fl.step = nil
				_, _ = old.WriteString(want[0] + "\n")
				if i == 1 {
					cancel()
				}
			}
		}
		if i == 1 {
			_, _ = old.WriteString("x\n") // read before the handoff
		}
		var s seen
		n, err := fl.poll(ctx, func(l []byte) { s.lines = append(s.lines, string(l)) }, func(string) {})
		if i == 0 {
			if err != nil || !same(s.lines, want) || n != 4 {
				t.Fatalf("across the rename: %+v, %d bytes, %v", s, n, err)
			}
			continue
		}
		if !errors.Is(err, context.Canceled) || n != 2 || !same(s.lines, []string{"x"}) {
			t.Fatalf("a handoff whose context ended: %+v, %d bytes, %v", s, n, err)
		}
		if s := pollOnce(t, fl); !same(s.lines, want) || s.gaps != nil {
			t.Fatalf("after the stopped handoff: %+v", s)
		}
	}
}

// A line Laurel's rotation cut, past the cap and with the marker at its head, is a gap too.
func TestFollowerCutOverlongLine(t *testing.T) {
	f := newFixture(t)
	fl := openAt(t, f.log)
	appendTo(t, f.log, string(marker)+strings.Repeat("x", maxLine))
	rename(t, f.log, f.log+".1")
	appendTo(t, f.log, "g\n")
	if s := pollOnce(t, fl); !same(s.lines, []string{"g"}) || !same(s.gaps, []string{gapCut}) {
		t.Fatalf("got %+v", s)
	}
}

// The cap is the collector's, so a record the collector keeps whole is a line here.
func TestMaxLineIsTheCollectors(t *testing.T) {
	if maxLine != rawrecord.MaxBytes {
		t.Fatalf("maxLine %d, rawrecord.MaxBytes %d", maxLine, rawrecord.MaxBytes)
	}
}

// Every line Laurel writes passes here: after the first, a line costs no allocation.
func TestSplitterReusesItsBuffer(t *testing.T) {
	var s lineSplitter
	in := []byte("a line\nanother line\n")
	s.feed(in, func([]byte) {}, func(string) {})
	if n := testing.AllocsPerRun(100, func() { s.feed(in, func([]byte) {}, func(string) {}) }); n != 0 {
		t.Fatalf("%v allocations per feed", n)
	}
}

func TestFollowerStartsAfterAOneByteLine(t *testing.T) {
	f := newFixture(t)
	appendTo(t, f.log, "x")
	fl := openAt(t, f.log)
	appendTo(t, f.log, "y\nz\n")
	if s := pollOnce(t, fl); !same(s.lines, []string{"z"}) {
		t.Fatalf("got %+v", s)
	}
}

// poll counts every byte it read, whichever way it returns: the service's silence rests on that count.
func TestFollowerCountsWhatItReadOnEveryReturn(t *testing.T) {
	f := newFixture(t)
	stopAt := func(fl *follower, want string) (int, error) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		return fl.poll(ctx, func(l []byte) {
			if string(l) == want {
				cancel()
			}
		}, func(string) {})
	}
	fl := openAt(t, f.log)
	appendTo(t, f.log, "a\nb\n")
	if n, err := stopAt(fl, "a"); n != 4 || !errors.Is(err, context.Canceled) {
		t.Errorf("a context ended by a line: %d bytes, %v", n, err)
	}
	appendTo(t, f.log, "cc\n")
	rename(t, f.log, f.log+".1")
	if s := pollOnce(t, fl); s.n != 3 {
		t.Errorf("before the new file: %+v", s)
	}
	appendTo(t, f.log, "d\n")
	if n, err := stopAt(fl, "d"); n != 2 || !errors.Is(err, context.Canceled) {
		t.Errorf("a context ended by the new file's line: %d bytes, %v", n, err)
	}
	appendTo(t, f.log, "eee\n")
	rename(t, f.log, f.log+".1")
	if err := os.Symlink(f.log+".1", f.log); err != nil {
		t.Fatal(err)
	}
	if n, err := stopAt(fl, ""); n != 4 || !errors.Is(err, syscall.ELOOP) {
		t.Errorf("a symlink in Laurel's place: %d bytes, %v", n, err)
	}
}

func TestFollowerClosesTheOldFile(t *testing.T) {
	f := newFixture(t)
	fl := openAt(t, f.log)
	rename(t, f.log, f.log+".1")
	appendTo(t, f.log, "a\n")
	pollOnce(t, fl)
	if n := openFDs(t, f.log+".1"); n != 0 {
		t.Fatalf("the old file still open %d times", n)
	}
}

// An overlong line keeps only its last len(marker)-1 bytes: a marker split there is found, nothing else joins them.
func TestFollowerOverlongLineKeepsOnlyItsTail(t *testing.T) {
	f := newFixture(t)
	fl := openAt(t, f.log)
	at := maxLine + 3*readChunk - (len(marker) - 1)
	appendTo(t, f.log, strings.Repeat("x", at)+string(marker)+strings.Repeat("x", readChunk)+"\n")
	if s := pollOnce(t, fl); s.lines != nil || !same(s.gaps, []string{gapOverlong}) {
		t.Fatalf("the marker with all but one byte in the first read: %+v", s.gaps)
	}
	tail := string(marker[1:])
	appendTo(t, f.log, string(marker[:1])+strings.Repeat("x", maxLine+readChunk-1-len(tail))+tail+strings.Repeat("x", 100)+"\n")
	if s := pollOnce(t, fl); s.lines != nil || s.gaps != nil {
		t.Fatalf("the line's head joined to its tail: %+v", s.gaps)
	}
}

// A file that shrank between the follower's seek to its end and its read of the last byte, as Laurel's file truncated
// between the two, is not followed: the read meets EOF, which Run sends as a gap.
func TestFollowerRefusesAFileThatShrankAfterItsSeek(t *testing.T) {
	f := newFixture(t)
	appendTo(t, f.log, "a line\n")
	afterSeek = func() {
		if err := os.Truncate(f.log, 0); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { afterSeek = nil })
	fl, err := openFollower(f.log)
	if fl != nil {
		fl.close()
	}
	if !errors.Is(err, io.EOF) {
		t.Fatalf("a file that shrank after the seek: %v", err)
	}
	if n := openFDs(t, f.log); n != 0 {
		t.Fatalf("the refused file still open %d times", n)
	}
}
