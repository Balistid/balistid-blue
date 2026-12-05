// Package buildinfo reports what this binary is, for status output and records.
package buildinfo

import (
	"fmt"
	"regexp"
)

// Version is set at release build time with -ldflags "-X"; a development build says so.
var Version = "dev"

var commitID = regexp.MustCompile(`^[0-9a-f]{40}$`)

// String returns the name and version printed by `balistid version`.
func String() string {
	return fmt.Sprintf("balistid %s", Version)
}

// IsCommitID reports whether s is a full lower-case commit id.
func IsCommitID(s string) bool { return commitID.MatchString(s) }
