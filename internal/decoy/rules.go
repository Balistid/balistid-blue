package decoy

import (
	"fmt"
	"strings"

	"github.com/Balistid/balistid-blue/internal/detect"
)

// RulesText is the decoys' audit rules (ADR 0085, 0087), merged first by augenrules (00-balistid-decoy.rules): -c
// first, so a line that fails to load (a decoy removed before the boot) stops none after it. Each decoy is watched on
// an open of either ABI and on write and attribute change; perm=r would add getxattr and listxattr, so every `ls -l`
// of the home would be a record of each decoy. The test decoy, when there is one, is watched on an open only. The
// installer writes it on the host; the range's guest writes it for its own random decoy (ADR 0059 point 3).
func RulesText(st State) []byte {
	var b strings.Builder
	b.WriteString("-c\n## Balistid Blue decoys (ADR 0085, 0087), drawn by balistid-install; root's only.\n")
	open := func(p string) {
		for _, arch := range []string{"b64", "b32"} {
			fmt.Fprintf(&b, "-a always,exit -F arch=%s -S open,openat,openat2 -F path=%s -k %s\n", arch, p, auditKey)
		}
	}
	for _, d := range st.Decoys {
		open(d.Path)
		fmt.Fprintf(&b, "-a always,exit -F path=%s -F perm=wa -k %s\n", d.Path, auditKey)
	}
	if st.TestPath != "" {
		open(st.TestPath)
	}
	return []byte(b.String())
}

// ReadRule is the service's own match for a read of the decoy with inode ino, by any name: the range's guest judges
// its decoy with it rather than with a copy.
func ReadRule(ino uint64) detect.Rule { return decoyRule(ino) }
