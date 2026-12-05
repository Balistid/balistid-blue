package auditstat

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"golang.org/x/sys/unix"
)

// listSeq is the seq of Payloads' one request; nothing else on its socket asks.
const listSeq = 1

// Payloads is the kernel's loaded rule list unparsed, in its order: what readRules hashes. Only the range's guest
// calls it, to check that the decoys' rules load first and the rest are the shipped ones (ADR 0059 point 3); the
// host's poll stays readRules alone. It checks the same framing and bounds as readRules.
func Payloads() ([][]byte, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_AUDIT)
	if err != nil {
		return nil, fmt.Errorf("auditstat: netlink socket: %w", err)
	}
	defer unix.Close(fd) //nolint:errcheck // read only
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return nil, fmt.Errorf("auditstat: receive timeout: %w", err)
	}
	l := netlinkLink(fd)
	if err := l.send(listRequest(listSeq)); err != nil {
		return nil, err
	}
	return readPayloads(l.recv, listSeq)
}

// readPayloads is readRules keeping each payload instead of hashing it.
func readPayloads(next func() ([]byte, uint32, error), seq uint32) ([][]byte, error) {
	var out [][]byte
	total := 0
	for {
		b, port, err := next()
		if err != nil {
			return nil, err
		}
		payload, done, err := decodeRule(b, port, seq)
		switch {
		case err != nil:
			return nil, err
		case done:
			return out, nil
		case len(out) == maxRules || total+len(payload) > maxRuleBytes:
			return nil, fmt.Errorf("auditstat: a rule list over %d rules or %d bytes", maxRules, maxRuleBytes)
		}
		total += len(payload)
		out = append(out, payload)
	}
}

// DigestOf is Rules over payloads as readRules computes it from the kernel's list.
func DigestOf(payloads [][]byte) Rules {
	h := sha256.New()
	h.Write([]byte(rulesLabel + "\x00"))
	for _, p := range payloads {
		h.Write(binary.BigEndian.AppendUint32(nil, uint32(len(p)))) //nolint:gosec // under maxRuleMessage
		h.Write(p)
	}
	r := Rules{Count: uint32(len(payloads))} //nolint:gosec // at most maxRules
	h.Sum(r.Digest[:0])
	return r
}
