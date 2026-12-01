package decoy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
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
	if err := n.Send(ctx, "x"); err == nil || len(p.posts()) != 1 {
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
