package install

import (
	"context"
	"log/slog"
	"strconv"
	"strings"
)

// DecisionSchema is the version of the Decision record; a reader rejects another major version (ENGINEERING.md 3).
const DecisionSchema = 1

// Decision is what one run logs: installed, refused or stopped, the reason and what the release was.
type Decision struct {
	Outcome, Component, Commit, ManifestSHA256, Signer, Version, Reason string
}

// Attrs are the decision's fields for log/slog, schema_version first.
func (d Decision) Attrs() []slog.Attr {
	return []slog.Attr{slog.Int("schema_version", DecisionSchema), slog.String("outcome", d.Outcome),
		slog.String("component", d.Component), slog.String("commit", d.Commit),
		slog.String("manifest_sha256", d.ManifestSHA256), slog.String("signer", d.Signer),
		slog.String("version", d.Version), slog.String("reason", d.Reason)}
}

// Line is the decision as one journal line of key=value fields; values are quoted where they need it.
func (d Decision) Line() string {
	var b strings.Builder
	b.WriteString("balistid-install")
	for _, a := range d.Attrs() {
		v := a.Value.String()
		if v == "" || strings.ContainsFunc(v, func(r rune) bool { return r <= ' ' || r == '"' || r == '=' || r > '~' }) {
			v = strconv.Quote(v)
		}
		b.WriteString(" " + a.Key + "=" + v)
	}
	return b.String()
}

// logDecision writes d to stderr as structured fields and to the journal through logger; a logger that fails is
// reported, not hidden.
func logDecision(ctx context.Context, d Decision) {
	slog.LogAttrs(ctx, slog.LevelInfo, "balistid-install decision", d.Attrs()...)
	if err := runCommand(ctx, []string{"/usr/bin/logger", "-t", "balistid-install", "--", d.Line()}); err != nil {
		slog.ErrorContext(ctx, "the decision did not reach the journal", "err", err)
	}
}
