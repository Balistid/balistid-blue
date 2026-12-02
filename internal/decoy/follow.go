package decoy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
)

const (
	// maxLine caps one line of Laurel's file: the collector keeps a record whole up to the same 2 MiB
	// (rawrecord.MaxBytes), and a decoy's read is far smaller.
	maxLine   = 2 << 20
	readChunk = 64 << 10
	// maxDecode caps a decoy line that is decoded: decoding takes up to about 52 times the line (14 MiB at the cap),
	// and the unit's MemoryMax is 64 MiB. An open's record is under 1 KiB even after an exec with 1 MB of argv (Laurel 0.8.2).
	maxDecode = 256 << 10
)

// marker is the decoy rules' audit key (ADR 0085 point 1) as Laurel writes the field: only a line that holds it is
// decoded. The bare word is in every record of the service's own unit (enrich.systemd) and in any argv. No closing
// quote: Laurel writes a second key as "%01other" after the first.
var marker = []byte(`"key":"` + auditKey)

// afterSeek is a test's hook between openFollower's seek to the end and its read of the last byte; nil on the host.
var afterSeek func()

// Causes of a gap: a stretch of Laurel's file the service could not read for decoys.
const (
	gapOverlong = "overlong line"
	gapCut      = "cut line"
	gapSkipped  = "skipped generation"
	gapDecode   = "undecodable line"
	gapUnread   = "record unreadable"
	gapSilent   = "record silent"
)

// follower reads Laurel's file from its end when opened, across Laurel's rotation: audit.log becomes audit.log.1
// and a new audit.log is created (deploy/laurel/host.toml).
type follower struct {
	path  string
	f     *os.File
	ino   uint64
	lines lineSplitter
	buf   []byte
	step  func(at string) // a test's hook between the handoff's steps; nil on the host
}

func openFollower(path string) (*follower, error) {
	f, ino, err := openLog(path)
	if err != nil {
		return nil, err
	}
	fl := &follower{path: path, f: f, ino: ino, buf: make([]byte, readChunk)}
	last := []byte{'\n'}
	end, err := f.Seek(0, io.SeekEnd)
	if afterSeek != nil {
		afterSeek()
	}
	if end > 0 { // Seek returns 0 with its error
		_, err = f.ReadAt(last, end-1)
	}
	if err != nil {
		fl.close()
		return nil, fmt.Errorf("decoy: laurel's file: %w", bare(err))
	}
	fl.lines.skip = last[0] != '\n' // a line Laurel is still writing began before the service
	return fl, nil
}

func openLog(path string) (*os.File, uint64, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // main's fixed path
	if err != nil {
		return nil, 0, fmt.Errorf("decoy: laurel's file: %w", bare(err))
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, errors.New("decoy: laurel's file is not a regular file")
	}
	return f, inode(fi), nil
}

func (fl *follower) close() { _ = fl.f.Close() }

func (fl *follower) at(step string) {
	if fl.step != nil {
		fl.step(step)
	}
}

// poll hands each new line to line and each gap's cause to gap, and returns the bytes it read. When audit.log is
// another file, the new one is opened and kept first; then audit.log.1 must be the old one, or a generation went
// unread; then the old one is read to its end and the kept one is read next, whatever rotates after it was opened.
func (fl *follower) poll(ctx context.Context, line func([]byte), gap func(string)) (int, error) {
	n, err := fl.drain(ctx, line, gap)
	if err != nil {
		return n, err
	}
	fi, err := os.Lstat(fl.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return n, nil // between Laurel's rename and its new file
	case err != nil:
		return n, fmt.Errorf("decoy: laurel's file: %w", bare(err))
	case inode(fi) == fl.ino:
		return n, nil
	}
	fl.at("seen")
	f, ino, err := openLog(fl.path)
	if errors.Is(err, fs.ErrNotExist) {
		return n, nil // renamed again, not yet created: keep the old file, and resolve the chain once one opens
	}
	if err != nil {
		return n, err
	}
	if ino == fl.ino { // audit.log is the old file again: stay on the fd that has read it
		_ = f.Close()
		return n, nil
	}
	fl.at("opened")
	if old, err := os.Lstat(fl.path + ".1"); err != nil || inode(old) != fl.ino {
		gap(gapSkipped)
	}
	fl.at("checked")
	m, err := fl.drain(ctx, line, gap)
	if n += m; err != nil {
		_ = f.Close()
		return n, err
	}
	fl.lines.cut(gap)
	fl.close()
	fl.f, fl.ino = f, ino
	m, err = fl.drain(ctx, line, gap)
	return n + m, err
}

func (fl *follower) drain(ctx context.Context, line func([]byte), gap func(string)) (int, error) {
	total := 0
	for ctx.Err() == nil {
		n, err := fl.f.Read(fl.buf)
		total += n
		fl.lines.feed(fl.buf[:n], line, gap)
		switch {
		case errors.Is(err, io.EOF): // a regular file's end, never (0, nil)
			return total, nil
		case err != nil:
			return total, fmt.Errorf("decoy: laurel's file: %w", bare(err))
		}
	}
	return total, fmt.Errorf("decoy: %w", ctx.Err())
}

func inode(fi fs.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

// lineSplitter gathers lines up to maxLine. A longer line is not kept: only whether it held the marker, so a decoy's
// record cut by the cap is a gap and never a silent miss.
type lineSplitter struct {
	buf  []byte
	over bool // the line passed maxLine; buf keeps its last len(marker)-1 bytes, where a marker may begin
	hit  bool // the overlong line held the marker
	skip bool // the line began before the service: dropped whole
}

func (s *lineSplitter) feed(p []byte, line func([]byte), gap func(string)) {
	for {
		i := bytes.IndexByte(p, '\n')
		if i < 0 {
			s.add(p)
			return
		}
		s.add(p[:i])
		switch {
		case s.skip:
		case s.over:
			if s.hit {
				gap(gapOverlong)
			}
		default:
			line(s.buf)
		}
		s.reset()
		p = p[i+1:]
	}
}

func (s *lineSplitter) add(seg []byte) {
	switch {
	case s.skip:
	case !s.over && len(s.buf)+len(seg) <= maxLine:
		s.buf = append(s.buf, seg...)
	default:
		w := append(s.buf, seg...)
		s.hit = s.hit || bytes.Contains(w, marker)
		s.over = true
		s.buf = append(s.buf[:0], w[len(w)-min(len(w), len(marker)-1):]...)
	}
}

// cut ends a line its file ended without a newline: Laurel moved on to a new file.
func (s *lineSplitter) cut(gap func(string)) {
	if s.hit || bytes.Contains(s.buf, marker) { // a skipped line keeps nothing
		gap(gapCut)
	}
	s.reset()
}

func (s *lineSplitter) reset() { *s = lineSplitter{buf: s.buf[:0]} }
