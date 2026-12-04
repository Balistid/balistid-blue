package install

import (
	"slices"
	"strings"
	"testing"
)

// The decision is a record: schema_version first, then fixed fields, for slog as attributes and for the journal as
// one line whose values cannot split it.
func TestDecisionIsARecordWithItsSchema(t *testing.T) {
	d := Decision{Outcome: "refused", Component: "decoy", Version: "dev", Reason: "bad maintainer name"}
	var keys []string
	for _, a := range d.Attrs() {
		keys = append(keys, a.Key)
	}
	want := []string{"schema_version", "outcome", "component", "commit", "manifest_sha256", "signer", "version", "reason"}
	if !slices.Equal(keys, want) || d.Attrs()[0].Value.Int64() != 1 {
		t.Fatalf("attributes %v", d.Attrs())
	}
	d.Reason = "a\nb=\"c\" d"
	if line := d.Line(); strings.Count(line, "\n") != 0 || !strings.HasSuffix(line, ` reason="a\nb=\"c\" d"`) {
		t.Fatalf("line %q", line)
	}
}
