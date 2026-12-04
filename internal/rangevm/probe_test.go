package rangevm

import (
	"strings"
	"testing"
)

// probeRun is a one-boot report of trial name with facts in order, base values changed by name=value;
// a name without "=" is left out, an unknown name added.
func probeRun(name string, order []string, base map[string]string, change ...string) Outcome {
	values := map[string]string{FactTrial: name, FactPhase: "1", FactKernel: TargetKernel}
	for k, v := range base {
		values[k] = v
	}
	order = append([]string(nil), order...)
	for _, c := range change {
		k, v, set := strings.Cut(c, "=")
		if _, known := values[k]; set && !known {
			order = append(order, k)
		}
		if set {
			values[k] = v
		} else {
			delete(values, k)
		}
	}
	var o Outcome
	for _, k := range order {
		if v, ok := values[k]; ok {
			o.Facts = append(o.Facts, Record{Name: k, Value: v})
		}
	}
	return o
}

func judgeCases(t *testing.T, name string, run func(change ...string) Outcome, cases map[string][]string) {
	t.Helper()
	tr := trial(t, name)
	if v, r := JudgeTrial(tr, run(), cleanBuild, cleanBuild); v != Pass {
		t.Fatalf("%s sound run: %s (%s)", name, v, r)
	}
	for want, changes := range cases {
		for _, c := range changes {
			if v, r := JudgeTrial(tr, run(strings.Split(c, ",")...), cleanBuild, cleanBuild); v != want {
				t.Errorf("%s with %s: %s (%s); want %s", name, c, v, r, want)
			}
		}
	}
}

func TestJudgeRecord(t *testing.T) {
	base := map[string]string{
		FactRecord131K: RecordWhole, FactRecord2M: RecordWhole, FactRecord6M: RecordTruncated, FactMalformedStored: "3",
		FactStatsAfter: "yes", FactStatsTruncated: "2", FactStoredTruncated: "2", FactStatsMalformed: "3", FactStoredMalformed: "3",
		FactLostRecords: "0",
	}
	run := func(change ...string) Outcome { return probeRun("record-max", recordFacts, base, change...) }
	judgeCases(t, "record-max", run, map[string][]string{
		Miss: {
			"record_131k=missing", "record_2m=truncated", "record_2m=cut", "record_6m=whole", "record_6m=missing",
			"malformed_stored=2", "malformed_stored=4", "stats_truncated=1", "stats_malformed=4", "lost_records=1",
			"stats_truncated=3,stored_truncated=3,stats_malformed=4,stored_malformed=4,record_6m=missing",
		},
		Invalid: {
			"stats_after=no", "stats_after=", "trial=refusal-flood", "stats_truncated=-1", "kernel=6.0.0", "record_6m", "canary=seen",
			"stored_truncated=1,stats_truncated=1", "stored_malformed=2,stats_malformed=2",
		},
		Pass: {"stats_truncated=5,stored_truncated=5", "stats_malformed=9,stored_malformed=9"},
	})
}

func TestJudgeRefusal(t *testing.T) {
	base := map[string]string{
		FactAttemptsRoot: "15000", FactAttemptsOther: "14900", FactRefusedCount: "29900", FactRefusedUID: "29900",
		FactSummaries: "3", FactMaxLatencyMS: "60500", FactSummaryFields: "ok", FactOtherRecords: "0",
	}
	run := func(change ...string) Outcome { return probeRun("refusal-flood", refusalFacts, base, change...) }
	judgeCases(t, "refusal-flood", run, map[string][]string{
		Miss: {
			"refused_count=29899", "refused_count=29901", "refused_uid=29899", "summary_fields=rule_version",
			"summaries=0", "summaries=2", "summaries=6", "max_latency_ms=60501", "other_records=1",
		},
		Invalid: {
			"attempts_root=14849,refused_count=29749,refused_uid=29749", "attempts_other=0,refused_count=15000,refused_uid=15000",
			"summaries=x", "max_latency_ms", "kernel=6.0.0", "trial=record-max",
			"attempts_root=15001,refused_count=29901,refused_uid=29901", "attempts_other=18446744073709551615",
		},
		Pass: {"max_latency_ms=0", "summaries=5", "attempts_root=14850,refused_count=29750,refused_uid=29750"},
	})
}

func TestJudgeReady(t *testing.T) {
	run := func(change ...string) Outcome {
		return probeRun("ready-1", readyFacts, map[string]string{FactReadyMS: "12000"}, change...)
	}
	judgeCases(t, "ready-1", run, map[string][]string{
		Miss:    {"ready_ms=none", "ready_ms=30001"},
		Invalid: {"ready_ms=-1", "ready_ms=12.5", "ready_ms=", "ready_ms", "kernel=6.0.0", "trial=ready-2"},
		Pass:    {"ready_ms=30000", "ready_ms=0"},
	})
}

func TestJudgeExposure(t *testing.T) {
	const c = "balistid-collector.service="
	const rest = ",balistid-ledger.service=0.8,balistid-relay.service=1.3,balistid-announce.service=0.8," +
		"balistid-announce-suspend.service=0.8,balistid-pi.service=1.5,balistid-pi-failed.service=1.5,balistid-net.service=1.5,balistid-decoy.service=1.6," +
		"balistid-decoy-sleep.service=1.6,balistid-auditstat.service=3.9"
	run := func(change ...string) Outcome {
		return probeRun("exposure", exposureFacts, map[string]string{FactExposure: c + "0.8" + rest}, change...)
	}
	tr := trial(t, "exposure")
	for want, reports := range map[string][]string{
		Miss: {c + "2.6" + rest, c + "10.0" + rest, c + "0.8" + strings.Replace(rest, "relay.service=1.3", "relay.service=2.6", 1),
			c + "0.8" + strings.Replace(rest, "pi.service=1.5", "pi.service=9.4", 1),
			c + "0.8" + strings.Replace(rest, "pi-failed.service=1.5", "pi-failed.service=9.4", 1),
			c + "0.8" + strings.Replace(rest, "decoy.service=1.6", "decoy.service=2.6", 1),
			c + "0.8" + strings.Replace(rest, "decoy-sleep.service=1.6", "decoy-sleep.service=2.6", 1)},
		Invalid: {c + "2.55" + rest, c + "2" + rest, "0.8", "laurel.service=0.8", "balistid-normalizer.service=0.8", c + "0.8,", c + "100.0" + rest,
			c + "0.8,x", c + "0.8" + rest + ",balistid-normalizer.service=2.5", c + "0.8" + rest + ",balistid-runner-build.service=4.6",
			c + "0.8" + rest + "," + c + "0.8", c + "0.8", c + "0.8" + strings.Replace(rest, ",balistid-ledger.service=0.8", "", 1),
			c + "0.8" + strings.Replace(rest, ",balistid-pi-failed.service=1.5", "", 1),
			c + "0.8" + strings.Replace(rest, ",balistid-decoy-sleep.service=1.6", "", 1),
			c + "0.8" + rest + ",balistid-pi.service=0.8", c + "0.8" + rest + ",balistid-range-witness.service=0.8"},
		Pass: {c + "2.5" + rest, c + "0.0" + rest, strings.TrimPrefix(rest, ",") + "," + c + "0.8"},
	} {
		for _, rep := range reports {
			o := probeRun("exposure", exposureFacts, map[string]string{FactExposure: rep})
			if v, r := JudgeTrial(tr, o, cleanBuild, cleanBuild); v != want {
				t.Errorf("%q: %s (%s); want %s", rep, v, r, want)
			}
		}
	}
	judgeCases(t, "exposure", run, map[string][]string{Invalid: {"exposure", "kernel=6.0.0"}})
	// auditstat is scored by its own metric, at most 4.0 (ADR 0007); the recorder's 2.5 does not judge it.
	auditstat := trial(t, "exposure-auditstat")
	for want, reports := range map[string][]string{
		Pass: {c + "0.8" + rest, c + "2.6" + rest, c + "0.8" + strings.Replace(rest, "auditstat.service=3.9", "auditstat.service=4.0", 1)},
		Miss: {c + "0.8" + strings.Replace(rest, "auditstat.service=3.9", "auditstat.service=4.1", 1)},
		Invalid: {c + "0.8" + strings.Replace(rest, ",balistid-auditstat.service=3.9", "", 1),
			c + "0.8" + rest + ",balistid-auditstat.service=0.8"},
	} {
		for _, rep := range reports {
			o := probeRun("exposure-auditstat", exposureFacts, map[string]string{FactExposure: rep})
			if v, r := JudgeTrial(auditstat, o, cleanBuild, cleanBuild); v != want {
				t.Errorf("auditstat %q: %s (%s); want %s", rep, v, r, want)
			}
		}
	}
}

func TestJudgeCPU(t *testing.T) {
	base := map[string]string{
		FactGenerated: "600000", FactWindowMin: "10000", FactStealWindows: windows(600),
		FactCollectorUS: "150000000", FactAuditdUS: "150000000", FactUnits: "same", FactStored: "600000", FactMissing: "0",
	}
	run := func(change ...string) Outcome { return probeRun("cpu-1000", cpuFacts, base, change...) }
	// Steal over 1 % in one span makes the run INVALID either way (ADR 0057), as does a series not covering the load.
	// The worst span is kept as a measure, unless the series is malformed or reported twice.
	tr := trial(t, "cpu-1000")
	if m := Measures(tr, run(FactStealWindows+"="+windows(600, "7=1000:400:2"))); m[MeasureStealWorstPPM] != 10000 {
		t.Errorf("CPU worst steal measure %v", m)
	}
	twice := run()
	twice.Facts = append(twice.Facts, Record{Name: FactStealWindows, Value: windows(600)})
	for name, o := range map[string]Outcome{"malformed": run(FactStealWindows + "=1000:400"), "twice": twice} {
		if _, ok := Measures(tr, o)[MeasureStealWorstPPM]; ok {
			t.Errorf("%s series kept a steal measure", name)
		}
	}
	stolen := FactStealWindows + "=" + windows(600, "599=1000:400:5")
	for change, want := range map[[2]string]string{
		{stolen, ""}:                         Invalid,
		{stolen, "collector_usec=450000001"}: Invalid,
		{FactStealWindows + "=" + windows(600, "300=2500:1000:0"), "collector_usec=450000001"}: Invalid,
		{FactStealWindows + "=1000:400:0", ""}:                                                 Invalid,
		{FactStealWindows + "=", ""}:                                                           Invalid,
	} {
		changes := []string{change[0]}
		if change[1] != "" {
			changes = append(changes, change[1])
		}
		if v, r := JudgeTrial(tr, run(changes...), cleanBuild, cleanBuild); v != want {
			t.Errorf("%.40s… with %q: %s (%s); want %s", change[0], change[1], v, r, want)
		}
	}
	judgeCases(t, "cpu-1000", run, map[string][]string{
		Miss: {"collector_usec=450000001", "auditd_usec=600000001,collector_usec=0"},
		Invalid: {
			"generated=599999,stored=599999", "window_min=9999", "steal_windows", "units=collector restarted",
			"missing=1,stored=599999", "stored=599999", "auditd_usec=x", "collector_usec", "kernel=6.0.0",
			"collector_usec=18446744073709551615,auditd_usec=1", "window_min=600001", "auditd_usec=614400000001",
		},
		Pass: {"collector_usec=0,auditd_usec=0", "collector_usec=150000001", "collector_usec=599999999,auditd_usec=1",
			"auditd_usec=600000000,collector_usec=0"},
	})
}
