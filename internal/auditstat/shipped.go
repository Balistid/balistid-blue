package auditstat

// Loaded is what the kernel holds of a rules file: its rule list and the status fields the file sets (-f, -r, -b,
// --backlog_wait_time). A report says what is loaded; Shipped says what must be (ADR 0059, point 3).
type Loaded struct {
	Rules                                             Rules
	Failure, RateLimit, BacklogLimit, BacklogWaitTime uint32
}

// Loaded is what r reports loaded.
func (r Report) Loaded() Loaded {
	s := r.Status
	return Loaded{Rules: r.Rules, Failure: s.Failure, RateLimit: s.RateLimit, BacklogLimit: s.BacklogLimit,
		BacklogWaitTime: s.BacklogWaitTime}
}

// ShippedRulesSHA256 is the SHA-256 of deploy/audit/balistid.rules that Shipped pins: a test fails when the file
// changes until both are renewed, the digest from the range self-test's audit_rules fact.
const ShippedRulesSHA256 = "8e73f40072df4b5905fd407c76c9d2acc6c527b46aba26caecae2d509a0d9e74"

// Shipped is deploy/audit/balistid.rules as augenrules loads it on the range's kernel, linux 7.2.8 with audit 4.2.1:
// 79 rules: the exec, inject and memfd rules, the canary's watch and ADR 0061's rules (ADR 0059, point 3).
func Shipped() Loaded {
	return Loaded{
		// the self-test's audit_rules in range-kvm run 47433939171 (59ac375, result 20261204T220220Z-72497405)
		Rules: Rules{Count: 79, Digest: [32]byte{
			0x78, 0xce, 0x4e, 0x68, 0x96, 0x2a, 0x32, 0x50, 0xb6, 0x67, 0x79, 0xc5, 0x17, 0xe6, 0x6f, 0x2c,
			0xf6, 0xe8, 0x29, 0x76, 0xa6, 0xe2, 0xf1, 0x39, 0x0d, 0x81, 0xd7, 0x9f, 0x53, 0xcc, 0x7c, 0x3b,
		}},
		Failure: 1, RateLimit: 0, BacklogLimit: 65536, BacklogWaitTime: 60000,
	}
}
