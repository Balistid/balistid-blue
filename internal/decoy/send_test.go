package decoy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// phone is a fake ntfy over TLS: it answers each post with the next status in plan (200 once plan is used up), 0
// meaning a dropped connection, and keeps what reached it.
type phone struct {
	srv  *httptest.Server
	mu   sync.Mutex
	plan []int
	got  []string
	path []string
	hdr  []string // each post's X-Sequence-ID and In, "seq/in"
	ch   chan string
	hook func(body string) // runs before the answer, outside the lock
}

func newPhone(t *testing.T, plan ...int) *phone {
	t.Helper()
	p := &phone{plan: plan, ch: make(chan string, 64)}
	p.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<10))
		p.mu.Lock()
		status := http.StatusOK
		if len(p.plan) > 0 {
			status, p.plan = p.plan[0], p.plan[1:]
		}
		p.got = append(p.got, string(body))
		p.path = append(p.path, r.Method+" "+r.URL.Path)
		p.hdr = append(p.hdr, r.Header.Get("X-Sequence-ID")+"/"+r.Header.Get("In"))
		hook := p.hook
		p.mu.Unlock()
		if hook != nil {
			hook(string(body))
		}
		if status == 0 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
			return
		}
		w.WriteHeader(status)
		if status == http.StatusOK {
			p.ch <- string(body)
		}
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *phone) sender(t *testing.T) *Ntfy {
	t.Helper()
	c := p.srv.Client()
	c.Timeout = 5 * time.Second
	n, err := NewNtfy(p.srv.URL+"/", testTopic, c)
	if err != nil {
		t.Fatal(err)
	}
	n.Backoff = []time.Duration{time.Millisecond, time.Millisecond}
	return n
}

func (p *phone) posts() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string{}, p.got...)
}

func TestNtfySendsAndTriesTransientFailuresThreeTimes(t *testing.T) {
	for _, c := range []struct {
		name  string
		plan  []int
		tries int
		ok    bool
	}{
		{"accepted", nil, 1, true},
		{"one 500", []int{500}, 2, true},
		{"two 503 and a 429", []int{503, 429}, 3, true},
		{"three 502", []int{502, 502, 502}, 3, false},
		{"a dropped connection twice", []int{0, 0}, 3, true},
		{"dropped three times", []int{0, 0, 0}, 3, false},
		{"a 400 is not tried again", []int{400}, 1, false},
		{"a 403 is not tried again", []int{403}, 1, false},
		{"a redirect is a failure", []int{301}, 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newPhone(t, c.plan...)
			err := p.sender(t).Send(t.Context(), "shadow: started")
			if (err == nil) != c.ok {
				t.Fatalf("err %v, want ok %v", err, c.ok)
			}
			if err != nil && (strings.Contains(err.Error(), testTopic) || strings.Contains(err.Error(), p.srv.URL)) {
				t.Fatalf("the error names the URL: %v", err)
			}
			got := p.posts()
			if len(got) != c.tries {
				t.Fatalf("%d tries, want %d", len(got), c.tries)
			}
			for i, b := range got {
				if b != "shadow: started" || p.path[i] != "POST /"+testTopic {
					t.Fatalf("try %d: %s %q", i, p.path[i], b)
				}
			}
		})
	}
}

func TestNtfyStopsWithItsContext(t *testing.T) {
	p := newPhone(t, 500, 500)
	n := p.sender(t)
	n.Backoff = []time.Duration{time.Hour, time.Hour}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := n.Send(ctx, "x"); !errors.Is(err, context.DeadlineExceeded) || len(p.posts()) != 1 {
		t.Fatalf("err %v after %d tries", err, len(p.posts()))
	}
}

func TestNewNtfyRefuses(t *testing.T) {
	timed := &http.Client{Timeout: time.Second}
	for name, c := range map[string]struct {
		base, topic string
		client      *http.Client
	}{
		"plain http":         {"http://ntfy.sh/", testTopic, timed},
		"no final slash":     {"https://ntfy.sh", testTopic, timed},
		"a short topic":      {NtfyURL, "abc", timed},
		"a topic with a /":   {NtfyURL, testTopic[:40] + "/x", timed},
		"no client":          {NtfyURL, testTopic, nil},
		"a client unlimited": {NtfyURL, testTopic, &http.Client{}},
	} {
		if _, err := NewNtfy(c.base, c.topic, c.client); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	n, err := NewNtfy(NtfyURL, testTopic, timed)
	if err != nil || n.url != "https://ntfy.sh/"+testTopic || len(n.Backoff) != 2 {
		t.Fatalf("%+v, %v", n, err)
	}
}

// tripper is a transport in the test's hands: no network.
type tripper func(*http.Request) (*http.Response, error)

func (f tripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// replyBody counts what was read of a reply and whether it was closed.
type replyBody struct {
	r      io.Reader
	read   int
	closed bool
}

func (b *replyBody) Read(p []byte) (int, error) {
	if b.closed {
		return 0, errors.New("read after close")
	}
	n, err := b.r.Read(p)
	b.read += n
	return n, err
}

func (b *replyBody) Close() error { b.closed = true; return nil }

// answered is an Ntfy whose every try gets answer's reply, without waiting between tries; tries counts them.
func answered(t *testing.T, answer func(r *http.Request) (*http.Response, error)) (*Ntfy, *int) {
	t.Helper()
	tries := 0
	n, err := NewNtfy(NtfyURL, testTopic, &http.Client{Timeout: time.Minute, Transport: tripper(func(r *http.Request) (*http.Response, error) {
		tries++
		return answer(r)
	})})
	if err != nil {
		t.Fatal(err)
	}
	n.Backoff = []time.Duration{0, 0}
	return n, &tries
}

func status(code int, b *replyBody) func(*http.Request) (*http.Response, error) {
	return func(r *http.Request) (*http.Response, error) {
		if b == nil {
			b = &replyBody{r: strings.NewReader("")}
		}
		return &http.Response{StatusCode: code, Body: b, Header: http.Header{}, Request: r}, nil
	}
}

func TestNtfyJudgesEachStatus(t *testing.T) {
	for _, c := range []struct {
		code, tries int
		ok          bool
	}{{199, 1, false}, {200, 1, true}, {299, 1, true}, {300, 1, false}, {429, 3, false}, {499, 1, false}, {500, 3, false}} {
		n, tries := answered(t, status(c.code, nil)) //nolint:bodyclose // Send closes every reply
		if err := n.Send(t.Context(), "x"); (err == nil) != c.ok || *tries != c.tries {
			t.Errorf("status %d: err %v after %d tries", c.code, err, *tries)
		}
	}
}

func TestNtfyPostsPlainTextAndReadsAReplyUpTo4KiB(t *testing.T) {
	b := &replyBody{r: strings.NewReader(strings.Repeat("r", 8<<10))}
	var typ string
	n, _ := answered(t, func(r *http.Request) (*http.Response, error) {
		typ = r.Header.Get("Content-Type")
		return status(http.StatusOK, b)(r)
	})
	if err := n.Send(t.Context(), "x"); err != nil {
		t.Fatal(err)
	}
	if typ != "text/plain; charset=utf-8" || b.read != 4<<10 || !b.closed {
		t.Fatalf("content type %q, %d bytes of the reply read, closed %v", typ, b.read, b.closed)
	}
}

func TestNtfyKeepsTheCauseAndLogsEachFailedTry(t *testing.T) {
	var logs syncBuffer
	prev := slog.Default()
	slog.SetDefault(slog.New(ctxCheck{slog.NewJSONHandler(&logs, nil)}))
	defer slog.SetDefault(prev)
	n, _ := answered(t, status(http.StatusOK, nil)) //nolint:bodyclose // Send closes every reply
	if err := n.Send(t.Context(), "x"); err != nil || logs.String() != "" {
		t.Fatalf("an accepted post: %v, log %s", err, logs.String())
	}
	cause := errors.New("no route")
	n, tries := answered(t, func(*http.Request) (*http.Response, error) { return nil, cause })
	if err := n.Send(t.Context(), "x"); !errors.Is(err, cause) || *tries != 3 {
		t.Fatalf("a transport failure: %v after %d tries", err, *tries)
	}
	if got := strings.Count(logs.String(), `"msg":"decoy: post failed"`); got != 3 {
		t.Fatalf("%d failed tries logged: %s", got, logs.String())
	}
	n.url = "https://a b/"
	var host url.InvalidHostError
	if err := n.Send(t.Context(), "x"); !errors.As(err, &host) || *tries != 3 {
		t.Fatalf("a request that cannot be made: %v after %d tries", err, *tries)
	}
}

func TestNtfyWaitsItsBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start, at := time.Now(), []time.Duration{}
		n, err := NewNtfy(NtfyURL, testTopic, &http.Client{Timeout: time.Minute, Transport: tripper(func(r *http.Request) (*http.Response, error) {
			at = append(at, time.Since(start))
			return status(http.StatusServiceUnavailable, nil)(r)
		})})
		if err != nil {
			t.Fatal(err)
		}
		if err := n.Send(t.Context(), "x"); err == nil || !slices.Equal(at, []time.Duration{0, 2 * time.Second, 12 * time.Second}) {
			t.Fatalf("tries at %v: %v", at, err)
		}
	})
}

func TestNewNtfyTakesAnyTimeout(t *testing.T) {
	if _, err := NewNtfy(NtfyURL, testTopic, &http.Client{Timeout: time.Nanosecond}); err != nil {
		t.Fatal(err)
	}
}

// The dead-man's schedule carries its sequence and delay as ntfy's headers; an alarm carries neither, so it is never
// held back or replaced.
func TestScheduleSetsSequenceAndDelayAndSendSetsNeither(t *testing.T) {
	p := newPhone(t)
	n := p.sender(t)
	if err := n.Schedule(t.Context(), DeadmanText, DeadmanSequence, DeadmanIn); err != nil {
		t.Fatal(err)
	}
	if err := n.Send(t.Context(), "shadow: decoy 1 touched"); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if want := []string{"balistid-deadman/30m", "/"}; !slices.Equal(p.hdr, want) {
		t.Fatalf("headers %q, want %q", p.hdr, want)
	}
	if !slices.Equal(p.got, []string{DeadmanText, "shadow: decoy 1 touched"}) {
		t.Fatalf("bodies %q", p.got)
	}
}

func TestScheduleRetriesLikeSendAndRefusesBadHeaders(t *testing.T) {
	p := newPhone(t, http.StatusServiceUnavailable)
	n := p.sender(t)
	if err := n.Schedule(t.Context(), DeadmanText, DeadmanSequence, SleepIn); err != nil {
		t.Fatalf("a 503 then 200: %v", err)
	}
	for _, tc := range [][2]string{{"", "30m"}, {"Deadman", "30m"}, {"balistid-deadman\r\nX: y", "30m"},
		{DeadmanSequence, ""}, {DeadmanSequence, "0m"}, {DeadmanSequence, "30s"}, {DeadmanSequence, "30m\r\nX: y"},
		{DeadmanSequence, "tomorrow"}} {
		if err := n.Schedule(t.Context(), DeadmanText, tc[0], tc[1]); err == nil {
			t.Errorf("sequence %q, in %q: accepted", tc[0], tc[1])
		}
	}
	if got := len(p.posts()); got != 2 {
		t.Fatalf("%d posts, want the 503 and its retry only", got)
	}
}
