// Package tracker submits minimal behavioral alerts from the server.
package tracker

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/AOF-Tracker/aof-honeypot-js/internal/site"
)

const endpoint = "https://aoftracker.org/api/v1/reports"

var excluded = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.31.196.0/24"), netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("192.175.48.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2620:4f:8000::/48"),
	netip.MustParsePrefix("3fff::/20"), netip.MustParsePrefix("2a06:98c0:3600::103/128"),
}

func public(a netip.Addr) bool {
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Zone() != "" {
		return false
	}
	if a.Is6() && a.As16()[0]>>5 != 1 {
		return false
	} // IPv6 global unicast 2000::/3
	for _, p := range excluded {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

type Report struct {
	Type        string   `json:"type"`
	Value       string   `json:"value"`
	Framework   string   `json:"framework"`
	ObservedAt  string   `json:"observed_at"`
	Confidence  int      `json:"confidence"`
	Tags        []string `json:"tags"`
	SensorToken string   `json:"sensor_token,omitempty"`
}

func observation(addr netip.Addr, e site.Event, sensor string) (Report, bool) {
	addr = addr.Unmap()
	if e.LocalOnly || !e.Qualified || !e.Escalated || e.Level != "alert" || e.Score != 90 || !public(addr) || site.Crawler(addr) {
		return Report{}, false
	}
	kind := "ipv4"
	if addr.Is6() {
		kind = "ipv6"
	}
	// Every report uses the same generic label. This project detects and never attributes.
	return Report{kind, addr.String(), "AOF", time.Unix(e.Time, 0).UTC().Format(time.RFC3339), e.Score, []string{"hunt-only", "behavioral", sensor}, ""}, true
}

// Policy is evaluated even when uploads are disabled. A shadow run must
// apply the same configured monitor exclusions as a reporting installation.
type Policy struct {
	Shadow  bool
	exclude []netip.Prefix
}

func LoadPolicy() (Policy, error) {
	mode := os.Getenv("AOF_MODE")
	if mode != "" && mode != "live" && mode != "shadow" {
		return Policy{}, errors.New("AOF_MODE must be live or shadow")
	}
	policy := Policy{Shadow: mode == "shadow"}
	if raw := os.Getenv("AOF_EXCLUDE_CIDRS"); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			network, err := netip.ParsePrefix(strings.TrimSpace(part))
			if err != nil {
				return Policy{}, errors.New("invalid AOF_EXCLUDE_CIDRS")
			}
			policy.exclude = append(policy.exclude, network)
		}
	}
	return policy, nil
}

func (p Policy) Suppressed(ip netip.Addr) bool {
	for _, prefix := range p.exclude {
		if prefix.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

type Sender struct {
	policy      Policy
	key, sensor string
	client      *http.Client
	pending     chan Report
	done        chan struct{}
	cancel      context.CancelFunc
}

// A disabled sender has no credential, queue, goroutine, or network client.
func (p Policy) NewSender(key, sensor string) (*Sender, error) {
	if key == "" || p.Shadow {
		return nil, nil
	}
	if !strings.HasPrefix(key, "aof_") || len(key) != 68 {
		return nil, errors.New("invalid AOF_API_KEY format")
	}
	if _, err := hex.DecodeString(key[4:]); err != nil {
		return nil, errors.New("invalid AOF_API_KEY format")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Sender{policy: p, key: key, sensor: sensor, client: &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, pending: make(chan Report, 128), done: make(chan struct{}), cancel: cancel}
	go s.loop(ctx)
	return s, nil
}

// Observe never blocks the HTTP handler on AOF Tracker.
func (s *Sender) Observe(addr netip.Addr, e site.Event, sensorKey []byte) {
	if s == nil || s.policy.Suppressed(addr) {
		return
	}
	report, ok := observation(addr, e, s.sensor)
	if !ok {
		return
	}
	if len(sensorKey) > 0 {
		mac := hmac.New(sha256.New, sensorKey)
		mac.Write([]byte(report.Value))
		report.SensorToken = hex.EncodeToString(mac.Sum(nil))
	}
	select {
	case s.pending <- report:
	default:
		log.Print("AOF queue full, alert dropped")
	}
}

// Stop waits briefly for outstanding reports. Only call after stopping handlers.
func (s *Sender) Stop() {
	if s == nil {
		return
	}
	defer s.cancel()
	// Send a sentinel instead of closing a channel a timed-out handler may still use.
	select {
	case s.pending <- Report{}:
	case <-time.After(time.Second):
		return
	}
	select {
	case <-s.done:
	case <-time.After(5 * time.Second):
		log.Print("AOF drain timed out")
	}
}

func (s *Sender) loop(ctx context.Context) {
	defer close(s.done)
	var next time.Time
	for {
		var first Report
		select {
		case <-ctx.Done():
			return
		case first = <-s.pending:
		}
		if first.Type == "" {
			return
		}
		if delay := time.Until(next); delay > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
		}
		batch := []Report{first}
		last := false
	drain:
		for len(batch) < 50 {
			select {
			case r := <-s.pending:
				if r.Type == "" {
					last = true
					break drain
				}
				batch = append(batch, r)
			default:
				break drain
			}
		}
		pause := s.post(ctx, batch)
		next = time.Now().Add(max(time.Second, pause))
		if last {
			return
		}
	}
}

func (s *Sender) post(ctx context.Context, batch []Report) time.Duration {
	data, _ := json.Marshal(map[string][]Report{"reports": batch})
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(data))
	if err != nil {
		return 0
	}
	req.Header.Set("Authorization", "Bearer "+s.key)
	req.Header.Set("Content-Type", "application/json")
	res, err := s.client.Do(req)
	if err != nil {
		log.Print("AOF submission failed, check connectivity")
		return 0
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 8192))
	if res.StatusCode == http.StatusAccepted {
		log.Printf("AOF submission received (202), batch size %d", len(batch))
		return 0
	}
	log.Printf("AOF submission failed (HTTP %d), batch dropped", res.StatusCode)
	if res.StatusCode == 429 {
		seconds, err := strconv.Atoi(res.Header.Get("Retry-After"))
		if err != nil || seconds < 1 || seconds > 3600 {
			seconds = 60
		}
		return time.Duration(seconds) * time.Second
	}
	return 0
}
