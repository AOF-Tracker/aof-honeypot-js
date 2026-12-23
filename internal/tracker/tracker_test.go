package tracker

import (
	"encoding/json"
	"github.com/AOF-Tracker/aof-honeypot-js/internal/site"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type capture func(*http.Request) (*http.Response, error)

func (f capture) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFilters(t *testing.T) {
	for _, raw := range []string{"", "127.0.0.1", "10.1.2.3", "192.0.2.1", "100.64.0.1", "198.18.1.1", "169.254.2.1", "224.0.0.1", "240.0.0.1", "::1", "::ffff:10.0.0.1", "2001:db8::2", "fe80::1", "fc00::2", "2a06:98c0:3600::103"} {
		ip, _ := netip.ParseAddr(raw)
		if public(ip.Unmap()) {
			t.Fatalf("non-public address accepted: %s", raw)
		}
	}
	if _, err := (Policy{}).NewSender("bad", "test"); err == nil {
		t.Fatal("invalid key accepted")
	}
	disabled, err := (Policy{}).NewSender("", "test")
	if err != nil || disabled != nil {
		t.Fatal("expected disabled sender")
	}
	disabled.Observe(netip.Addr{}, site.Event{}, nil)
	disabled.Stop()
}

func TestPosting(t *testing.T) {
	secret := []byte("private-installation-test")
	// Public resolver addresses below are only inputs to a fake transport.
	key := "aof_" + strings.Repeat("b", 64)
	s, err := (Policy{}).NewSender(key, "test")
	if err != nil {
		t.Fatal(err)
	}
	var requests int
	s.client.Transport = capture(func(r *http.Request) (*http.Response, error) {
		requests++
		if r.URL.String() != endpoint || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer "+key || r.Header.Get("Content-Type") != "application/json" {
			t.Error("incorrect request")
		}
		body, _ := io.ReadAll(r.Body)
		var payload struct {
			Reports []Report `json:"reports"`
		}
		if json.Unmarshal(body, &payload) != nil || len(payload.Reports) != 1 {
			t.Error("incorrect envelope")
		} else {
			row := payload.Reports[0]
			if len(row.SensorToken) != 64 || row.Type != "ipv4" || row.Value != "1.1.1.1" || row.Framework != "AOF" || row.Confidence != 90 || row.ObservedAt != "2026-01-01T00:00:00Z" || len(row.Tags) != 3 || strings.Contains(string(body), "private") {
				t.Error("unexpected report")
			}
		}
		return &http.Response{StatusCode: 202, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	ip := netip.MustParseAddr("::ffff:1.1.1.1")
	e := site.Event{Level: "alert", Escalated: true, Qualified: true, Score: 90, Time: 1767225600, Source: "private", Reasons: []string{"private"}}
	s.Observe(ip, site.Event{Level: "alert", Score: 70}, secret)
	s.Observe(ip, site.Event{Level: "review", Escalated: true, Score: 35}, secret)
	s.Observe(netip.MustParseAddr("127.0.0.1"), e, secret)
	s.Observe(ip, e, secret)
	s.Stop()
	if requests != 1 {
		t.Fatal("expected one submission")
	}
	if row, ok := observation(netip.MustParseAddr("2606:4700:4700::1111"), e, "test"); !ok || row.Type != "ipv6" {
		t.Fatal("ipv6")
	}
}

func TestRedirectAndRateLimit(t *testing.T) {
	s, _ := (Policy{}).NewSender("aof_"+strings.Repeat("c", 64), "test")
	defer s.Stop()
	calls := 0
	s.client.Transport = capture(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://other.example"}}, Body: http.NoBody}, nil
		}
		return &http.Response{StatusCode: 429, Header: http.Header{"Retry-After": {"25"}}, Body: http.NoBody}, nil
	})
	s.post(t.Context(), nil)
	if calls != 1 {
		t.Fatal("followed redirect")
	}
	if s.post(t.Context(), nil) != 25*time.Second {
		t.Fatal("ignored retry-after")
	}
}

func TestReportingSafeguards(t *testing.T) {
	key := "aof_" + strings.Repeat("a", 64)
	t.Setenv("AOF_MODE", "shadow")
	t.Setenv("AOF_EXCLUDE_CIDRS", "1.1.1.0/24, 2606:4700::/32")
	// Exclusions apply without a sender, so a shadow run matches a live one.
	policy, err := LoadPolicy()
	if err != nil || !policy.Shadow {
		t.Fatal(err)
	}
	if s, err := policy.NewSender(key, "test"); err != nil || s != nil {
		t.Fatal("shadow mode created a sender")
	}
	if !policy.Suppressed(netip.MustParseAddr("1.1.1.1")) || !policy.Suppressed(netip.MustParseAddr("2606:4700::1")) || policy.Suppressed(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("exclusion mismatch")
	}
	for name, value := range map[string]string{"AOF_MODE": "Shadow", "AOF_EXCLUDE_CIDRS": "broken"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, value)
			if _, err := LoadPolicy(); err == nil {
				t.Fatal("accepted an invalid setting")
			}
		})
	}
	e := site.Event{Level: "alert", Score: 90, Escalated: true}
	if _, ok := observation(netip.MustParseAddr("1.1.1.1"), e, "test"); ok {
		t.Fatal("reported an unqualified event")
	}
	e.Qualified, e.LocalOnly = true, true
	if _, ok := observation(netip.MustParseAddr("1.1.1.1"), e, "test"); ok {
		t.Fatal("reported a local event")
	}
}
