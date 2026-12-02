package install

import (
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Balistid/balistid-blue/internal/decoy"
)

// A plan knows each of its decoys' names, the last one too, and no other.
func TestDecoyPlanKnowsEachName(t *testing.T) {
	p := decoyPlan{decoys: []decoy.Decoy{{Path: "/h/a"}, {Path: "/h/b"}, {Path: "/h/c"}}}
	for _, name := range []string{"a", "b", "c"} {
		if !p.hasName(name) {
			t.Errorf("%s not known", name)
		}
	}
	if p.hasName("d") || p.hasName("h") {
		t.Error("a name not drawn known")
	}
}

var testNamed = regexp.MustCompile(`^test-[0-9a-f]{16}$`)

// A draw makes 3, 4 or 5 decoys, each count seen over 90 draws, numbered from 1 in the user's home, and a test
// decoy's name of 64 random bits.
func TestDecoyDrawsThreeToFive(t *testing.T) {
	home, err := os.OpenRoot(t.TempDir())
	must(t, err)
	defer home.Close() //nolint:errcheck // read only
	counts := map[int]int{}
	for range 90 {
		p := decoyPlan{acct: Account{Home: fakeHome}}
		must(t, p.draw(home))
		counts[len(p.decoys)]++
		for i, d := range p.decoys {
			if d.Number != i+1 || path.Dir(d.Path) != fakeHome {
				t.Fatalf("decoy %d at %s", d.Number, d.Path)
			}
		}
		if !testNamed.MatchString(p.test) {
			t.Fatalf("test decoy %q", p.test)
		}
	}
	if len(counts) != 3 || counts[3] == 0 || counts[4] == 0 || counts[5] == 0 {
		t.Fatalf("counts %v", counts)
	}
}

var nameParts = regexp.MustCompile(`^\.?([a-z0-9]+)-(\d{8}|v(\d+)\.(\d+))(.+)$`)

// A name's tag is a date of the last four years or a version 1 to 4 with a minor 0 to 29, each kind and every
// version seen over 3000 draws, and some dates older than three years.
func TestDecoyNameTags(t *testing.T) {
	today := time.Now().UTC().Truncate(24 * time.Hour)
	first := today.AddDate(0, 0, -(4*365 - 1))
	majors, minors := map[int]bool{}, map[int]bool{}
	dates, old := 0, 0
	for range 3000 {
		name := decoyName()
		m := nameParts.FindStringSubmatch(name)
		if m == nil || !slices.Contains(decoyStems, m[1]) || !slices.Contains(decoySuffixes, m[5]) {
			t.Fatalf("name %q", name)
		}
		if m[3] == "" {
			d, err := time.Parse("20060102", m[2])
			if err != nil || d.Before(first) || d.After(time.Now().UTC()) {
				t.Fatalf("date tag %q, %v", m[2], err)
			}
			dates++
			if d.Before(today.AddDate(-3, 0, 0)) {
				old++
			}
			continue
		}
		major, _ := strconv.Atoi(m[3])
		minor, _ := strconv.Atoi(m[4])
		majors[major], minors[minor] = true, true
	}
	if dates == 0 || dates == 3000 || old == 0 {
		t.Errorf("%d date tags, %d older than three years", dates, old)
	}
	if len(majors) != 4 || !majors[1] || !majors[4] {
		t.Errorf("majors %v", majors)
	}
	for minor := range 30 {
		if !minors[minor] {
			t.Errorf("no minor %d", minor)
		}
	}
	if len(minors) != 30 {
		t.Errorf("minors %v", minors)
	}
}

// unnamed keeps an error's cause without the file name, and any other error as it is.
func TestUnnamedDropsOnlyTheName(t *testing.T) {
	plain := errors.New("plain")
	if got := unnamed(&fs.PathError{Op: "open", Path: "/home/user/.key", Err: syscall.ELOOP}); got != syscall.ELOOP { //nolint:errorlint // the very value
		t.Errorf("a path error: %v", got)
	}
	if got := unnamed(plain); got != plain { //nolint:errorlint // the very value
		t.Errorf("a plain error: %v", got)
	}
}

// lookupAccount gives passwd's uid, gid and home of a user, and refuses a name passwd does not know.
func TestLookupAccount(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skip("no passwd entry of this uid:", err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	if got, err := lookupAccount(u.Username); err != nil || got != (Account{UID: uid, GID: gid, Home: u.HomeDir}) {
		t.Errorf("%s: %+v, %v", u.Username, got, err)
	}
	var unknown user.UnknownUserError
	if got, err := lookupAccount("balistid-no-such-user"); err == nil || !errors.As(err, &unknown) ||
		!strings.HasPrefix(err.Error(), "look up balistid-no-such-user: ") || got != (Account{}) {
		t.Errorf("an unknown user: %+v, %v", got, err)
	}
}
