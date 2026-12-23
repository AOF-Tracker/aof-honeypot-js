package sensor

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

type captureTransport struct {
	mu          sync.Mutex
	bodies      [][]byte
	inventories [][]byte
	synced      chan struct{}
}

func (c *captureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.URL.String() == "https://aoftracker.org/api/v1/js-sites" {
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer aof_") {
			panic("invalid inventory request")
		}
		c.inventories = append(c.inventories, body)
		if c.synced != nil {
			close(c.synced)
		}
		return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
	}
	if r.URL.String() != "https://aoftracker.org/api/v1/reports" {
		panic("unexpected destination")
	}
	c.bodies = append(c.bodies, body)
	return &http.Response{StatusCode: 202, Body: http.NoBody}, nil
}

func TestAlertIntegration(t *testing.T) {
	t.Setenv("AOF_SENSOR_SECRET", "fixture-private-secret")
	capture := new(captureTransport)
	original := http.DefaultTransport
	http.DefaultTransport = capture
	defer func() { http.DefaultTransport = original }()
	key := "aof_" + strings.Repeat("f", 64)
	var logs bytes.Buffer
	s, stop, err := NewReporting(origin, &logs, key, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	host := origin
	if s.proxy != netip.MustParseAddr("127.0.0.1") {
		t.Fatal("wrong proxy")
	}
	// IPs are local test values only. All outgoing traffic is intercepted above.
	send := func(method, path, peer, forwarded string) string {
		req := httptest.NewRequest(method, host+path, nil)
		req.RemoteAddr = peer + ":2222"
		req.Header.Set("X-Real-IP", forwarded)
		req.Header.Set("X-Page-Event", "1")
		req.Header.Set("User-Agent", "private-agent/1.0")
		req.Header.Set("Cookie", "private=secret")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if strings.Contains(w.Body.String(), key) {
			t.Fatal("key exposed to client")
		}
		return w.Body.String()
	}
	for _, scenario := range []struct{ peer, first, second string }{
		{"192.0.2.1", "1.1.1.1", "1.1.1.1"}, // untrusted forwarding header
		{"127.0.0.1", "1.1.1.1", "8.8.8.8"}, // copied link
		{"127.0.0.1", "1.1.1.1", "1.1.1.1"},
	} {
		var ids receipt
		if err := json.Unmarshal([]byte(send("POST", Prefix+"open", scenario.peer, scenario.first)), &ids); err != nil {
			t.Fatal(err)
		}
		var link struct{ Manifest string }
		if err := json.Unmarshal([]byte(send("GET", Prefix+"links/"+ids.Link, scenario.peer, scenario.first)), &link); err != nil {
			t.Fatal(err)
		}
		send("GET", link.Manifest, scenario.peer, scenario.second)
		send("GET", link.Manifest, scenario.peer, scenario.second)
	}
	stop()
	if len(capture.bodies) != 0 || strings.Contains(logs.String(), "1.1.1.1") {
		t.Fatal("simple traversal should remain private")
	}
}
