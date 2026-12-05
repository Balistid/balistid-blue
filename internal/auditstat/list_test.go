package auditstat

import (
	"bytes"
	"testing"
)

// Payloads' reader keeps what readRules hashes, and DigestOf hashes it as readRules does.
func TestPayloadsAreWhatTheDigestCovers(t *testing.T) {
	list := append(rulesReply(5, testRules...), done(5))
	got, err := readPayloads(from(list), 5)
	if err != nil || len(got) != len(testRules) {
		t.Fatalf("%d payloads, %v", len(got), err)
	}
	for i := range got {
		if !bytes.Equal(got[i], testRules[i]) {
			t.Fatalf("payload %d differs", i)
		}
	}
	r, err := readRules(from(list), 5)
	if err != nil || DigestOf(got) != r || DigestOf(testRules[1:]) == r {
		t.Fatalf("DigestOf %+v, readRules %+v %v", DigestOf(got), r, err)
	}
	if _, err := readPayloads(from([][]byte{rulesReply(5, testRules[0])[0][:20]}), 5); err == nil {
		t.Error("a cut datagram passed")
	}
}
