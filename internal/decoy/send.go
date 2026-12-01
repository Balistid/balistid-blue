package decoy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// NtfyURL is the phone's channel the maintainer chose (ADR 0085 point 5); the topic after it is the only secret.
const NtfyURL = "https://ntfy.sh/"

const maxResponse = 4 << 10

// Sender posts one message to the phone.
type Sender interface {
	Send(ctx context.Context, text string) error
}

// Ntfy posts to one ntfy topic over HTTPS, itself: the topic is in no process's argv or environment (ADR 0085
// point 2). A transient failure is tried again after each wait in Backoff, so at most len(Backoff)+1 times.
type Ntfy struct {
	url     string
	http    *http.Client
	Backoff []time.Duration
}

// NewNtfy posts to base+topic; base is https and c has a timeout. The URL is never logged.
func NewNtfy(base, topic string, c *http.Client) (*Ntfy, error) {
	if !strings.HasPrefix(base, "https://") || !strings.HasSuffix(base, "/") || !topicGrammar.MatchString(topic) {
		return nil, errors.New("decoy: ntfy wants an https base ending with / and a topic of its grammar")
	}
	if c == nil || c.Timeout <= 0 {
		return nil, errors.New("decoy: the ntfy client needs a timeout")
	}
	return &Ntfy{url: base + topic, http: c, Backoff: []time.Duration{2 * time.Second, 10 * time.Second}}, nil
}

// Send posts text; every failed try is logged, and the last one's error returned.
func (n *Ntfy) Send(ctx context.Context, text string) error {
	for try := 0; ; try++ {
		transient, err := n.post(ctx, text)
		if err == nil {
			return nil
		}
		slog.WarnContext(ctx, "decoy: post failed", "try", try+1, "err", err)
		if !transient || try >= len(n.Backoff) {
			return err
		}
		t := time.NewTimer(n.Backoff[try])
		select {
		case <-ctx.Done():
			t.Stop()
			return fmt.Errorf("decoy: post: %w", ctx.Err())
		case <-t.C:
		}
	}
}

// post sends text once and reports whether a failure is worth another try: no answer, 429 or 5xx.
func (n *Ntfy) post(ctx context.Context, text string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.url, strings.NewReader(text))
	if err != nil {
		return false, fmt.Errorf("decoy: post request: %w", bare(err))
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	resp, err := n.http.Do(req)
	if err != nil {
		return ctx.Err() == nil, fmt.Errorf("decoy: post: %w", bare(err))
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponse))
	switch {
	case resp.StatusCode/100 == 2:
		return false, nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return true, fmt.Errorf("decoy: post: status %d", resp.StatusCode)
	}
	return false, fmt.Errorf("decoy: post: status %d", resp.StatusCode)
}
