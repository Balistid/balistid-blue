package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Balistid/balistid-blue/internal/auditstat"
	"github.com/Balistid/balistid-blue/internal/decoy"
	"github.com/Balistid/balistid-blue/internal/detect"
	"github.com/Balistid/balistid-blue/internal/unixsock"
)

// The self-test's decoy (range variant b, gate E): a random name drawn in this boot, never a host decoy's, in a
// root-only directory outside every shipped watch tree, with a harmless sibling beside it. Its rules file is the
// installer's (decoy.RulesText) under the installer's name, so it loads first, as on the host.
const (
	decoyRulesFile = "/etc/audit/rules.d/00-balistid-decoy.rules"
	decoyDir       = "/var/lib/balistid-range-decoy"
	decoySibling   = "notes"
)

// decoySetup writes the self-test boot's decoy, its sibling and its rules file, before audit-rules loads the rules.
func decoySetup() error {
	var b [8]byte
	_, _ = rand.Read(b[:]) // never fails: crypto/rand crashes the program instead
	name := "key-" + hex.EncodeToString(b[:])
	if err := os.Mkdir(decoyDir, 0o700); err != nil {
		return fmt.Errorf("decoy directory: %w", err)
	}
	for _, f := range []string{name, decoySibling} {
		if err := os.WriteFile(filepath.Join(decoyDir, f), []byte(f+"\n"), 0o600); err != nil {
			return fmt.Errorf("decoy file: %w", err)
		}
	}
	text := decoy.RulesText(decoy.State{Decoys: []decoy.Decoy{{Number: 1, Path: filepath.Join(decoyDir, name)}}})
	if err := os.WriteFile(decoyRulesFile, text, 0o640); err != nil { //nolint:gosec // augenrules' own mode for rules.d
		return fmt.Errorf("decoy rules file: %w", err)
	}
	return nil
}

// decoyRules is the number of rules the decoy file loads and the decoy's path in it.
func decoyRules() (int, string, error) { return decoyRulesIn(decoyRulesFile) }

// decoyRulesIn is decoyRules of the file at name; a file without a rule or a path is no decoy.
func decoyRulesIn(name string) (int, string, error) {
	f, err := os.Open(name) //nolint:gosec // the guest's own rules file
	if err != nil {
		return 0, "", fmt.Errorf("decoy rules file: %w", err)
	}
	defer f.Close() //nolint:errcheck // read only
	n, path := 0, ""
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) == 0 || fields[0] != "-a" {
			continue
		}
		n++
		for i, v := range fields[:len(fields)-1] {
			if v == "-F" && strings.HasPrefix(fields[i+1], "path=") {
				path = strings.TrimPrefix(fields[i+1], "path=")
			}
		}
	}
	if err := s.Err(); err != nil {
		return 0, "", fmt.Errorf("decoy rules file: %w", err)
	}
	if n == 0 || path == "" {
		return 0, "", errors.New("decoy rules file: no decoy rule in it")
	}
	return n, path, nil
}

// decoyRulesPinned is "pinned" when the kernel's list is the decoy file's rules first and then exactly the shipped
// ones (ADR 0059 point 3 as amended): by position, never by key, so no rule under the decoys' key hides in the count.
func decoyRulesPinned(payloads [][]byte, n int) string {
	if len(payloads) < n {
		return fmt.Sprintf("%d rules loaded, fewer than the decoy file's %d", len(payloads), n)
	}
	key := []byte("balistid-decoy")
	for i, p := range payloads[:n] {
		if !bytes.Contains(p, key) {
			return fmt.Sprintf("rule %d is not the decoys' (%d decoy rules expected first)", i+1, n)
		}
	}
	rest := auditstat.DigestOf(payloads[n:])
	if rest != auditstat.Shipped().Rules {
		return fmt.Sprintf("decoy rules %d first, then count %d digest %x", n, rest.Count, rest.Digest)
	}
	return "pinned"
}

// decoyRead is "caught,caught,quiet,quiet" when the store holds the decoy rules' match (decoy.ReadRule, the service's
// matcher) for head's and base64's reads of the decoy, none for ls -laR of its directory and none for the sibling's
// read: a stat, listing or xattr read of a decoy must make no record (ADR 0085, 0087), or every look at the home alarms.
func decoyRead(lines []byte, decoyIno, siblingIno uint64, readErr error) string {
	if readErr != nil {
		return "unread: " + readStatus(readErr)
	}
	head, b64, walk, sibling := "missed", "missed", "quiet", "quiet"
	sc := bufio.NewScanner(bytes.NewReader(lines))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		ev, err := detect.DecodeRecord(sc.Bytes())
		if err != nil {
			continue
		}
		switch {
		case decoy.ReadRule(siblingIno).Holds(ev):
			sibling = "alarmed"
		case !decoy.ReadRule(decoyIno).Holds(ev):
		case program(ev) == "ls":
			walk = "alarmed"
		case program(ev) == "head":
			head = "caught"
		case program(ev) == "base64":
			b64 = "caught"
		}
	}
	return strings.Join([]string{head, b64, walk, sibling}, ",")
}

// program is the base name of the record's process title's first argument.
func program(ev map[string]any) string {
	pt, _ := ev["PROCTITLE"].(map[string]any)
	argv, _ := pt["ARGV"].([]any)
	if len(argv) == 0 {
		return ""
	}
	a, _ := argv[0].(string)
	return filepath.Base(a)
}

// readDecoys reads the decoy with head and with base64, walks its directory with ls -laR, reads the sibling with head
// (as root: the guest's unit has no User=), and returns the decoy's and the sibling's inodes.
func readDecoys(ctx context.Context) (uint64, uint64, error) {
	_, path, err := decoyRules()
	if err != nil {
		return 0, 0, err
	}
	sibling := filepath.Join(decoyDir, decoySibling)
	var inos [2]uint64
	for i, p := range []string{path, sibling} {
		fi, err := os.Stat(p)
		if err != nil {
			return 0, 0, fmt.Errorf("decoy: %w", err)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return 0, 0, errors.New("decoy: no inode")
		}
		inos[i] = st.Ino
	}
	for _, argv := range decoyActions(path, sibling) {
		if err := exec.CommandContext(ctx, argv[0], argv[1:]...).Run(); err != nil { //nolint:gosec // fixed programs, our own files
			return 0, 0, fmt.Errorf("decoy %s %s: %w", filepath.Base(argv[0]), filepath.Base(argv[len(argv)-1]), err)
		}
	}
	return inos[0], inos[1], nil
}

// decoyActions are decoyRead's four, in its order: two reads of the decoy, a walk that lists it without opening it
// (stat, listing, xattrs), the sibling's read.
func decoyActions(path, sibling string) [][]string {
	return [][]string{
		{"/usr/bin/head", "-c", "1", path},
		{"/usr/bin/base64", path},
		{"/usr/bin/ls", "-laR", filepath.Dir(path)},
		{"/usr/bin/head", "-c", "1", sibling},
	}
}

// noDecoyFile refuses the decoy rules file on a boot that is not the self-test: a job or a trial runs with the
// repository's rules only.
func noDecoyFile() error {
	if _, err := os.Lstat(decoyRulesFile); !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%s exists outside the self-test: %w", decoyRulesFile, err)
	}
	return nil
}

// auditRulesWithDecoy is the self-test's audit_rules: the status fields as shipped, the auditstat report's rules
// the kernel's list as read now, and that list the decoy file's rules first and then exactly the shipped ones.
func auditRulesWithDecoy() string {
	uid, err := unixsock.LookupUID("balistid-auditstat")
	if err != nil {
		return err.Error()
	}
	r, err := auditstat.ReadReport(auditstat.ReportPath, uid)
	if err != nil {
		return err.Error()
	}
	payloads, err := auditstat.Payloads()
	if err != nil {
		return err.Error()
	}
	l := r.Loaded()
	if auditstat.DigestOf(payloads) != l.Rules {
		return "auditstat's report is not the kernel's list"
	}
	n, _, err := decoyRules()
	if err != nil {
		return err.Error()
	}
	if v := decoyRulesPinned(payloads, n); v != "pinned" {
		return v
	}
	// The status fields against Shipped's, with the rules the pin covers: what a renewed pin would take.
	l.Rules = auditstat.DigestOf(payloads[n:])
	return loadedAgrees(l)
}
