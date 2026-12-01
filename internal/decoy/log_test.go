package decoy

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"sync/atomic"
	"testing"
)

// lostCtx notes a log record made without its caller's context: slog turns a nil one into Background, which this
// package never passes.
var lostCtx atomic.Bool

// ctxCheck is a handler that passes every record on and notes one without its caller's context.
type ctxCheck struct{ slog.Handler }

func (h ctxCheck) Enabled(ctx context.Context, l slog.Level) bool {
	if ctx == context.Background() {
		lostCtx.Store(true)
	}
	return h.Handler.Enabled(ctx, l)
}

func (h ctxCheck) Handle(ctx context.Context, r slog.Record) error {
	if ctx == context.Background() {
		lostCtx.Store(true)
	}
	return h.Handler.Handle(ctx, r)
}

func (h ctxCheck) WithAttrs(a []slog.Attr) slog.Handler { return ctxCheck{h.Handler.WithAttrs(a)} }
func (h ctxCheck) WithGroup(name string) slog.Handler   { return ctxCheck{h.Handler.WithGroup(name)} }

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(ctxCheck{slog.NewTextHandler(os.Stderr, nil)}))
	code := m.Run()
	if code == 0 && lostCtx.Load() {
		fmt.Fprintln(os.Stderr, "FAIL: a log record or a send came without its caller's context")
		code = 1
	}
	os.Exit(code)
}
