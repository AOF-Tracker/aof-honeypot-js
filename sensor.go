// Package sensor is an optional, same-origin, per-page experiment. Mount it
// only on the reserved prefix. It never inspects the rest of the host site.
package sensor

import (
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AOF-Tracker/aof-honeypot-js/internal/site"
	"github.com/AOF-Tracker/aof-honeypot-js/internal/tracker"
)

const Prefix = "/_signals/"
const limit = 4096

//go:embed client.min.js
var client []byte

// Tag is stable and cacheable. The hash pins the exact script bytes.
func Tag() template.HTML { return tag("") }

func tag(view string) template.HTML {
	digest := sha512.Sum384(client)
	attr := ""
	if view != "" {
		attr = ` data-view="` + view + `"`
	}
	// Only fixed markup, a digest and locally generated hex are interpolated.
	return template.HTML(fmt.Sprintf(`<script defer data-errors src="%sv1.js" integrity="sha384-%s" referrerpolicy="no-referrer"%s></script>`, Prefix, base64.StdEncoding.EncodeToString(digest[:]), attr))
}

type page struct {
	proof           *site.Proof
	started         int64
	source, channel string
	// Only currently usable capabilities are indexed. All are independent
	// random values. The event ID is not a capability.
	keys  []string
	state site.State
}
type capability struct {
	p      *page
	used   bool
	answer []byte
}

type eventLog struct {
	sync.Mutex
	*json.Encoder
}

type Collector struct {
	sensorKey    []byte
	sender       *tracker.Sender
	proxy        netip.Addr
	origin, host string
	now          func() int64
	mu           sync.Mutex
	pages        list.List
	routes       map[string]*capability
	events       *eventLog
}

func New(origin string, events io.Writer) (*Collector, error) {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") ||
		u.Hostname() == "" || u.User != nil || strings.ContainsAny(u.Host, "*,%") ||
		strings.HasSuffix(u.Host, ":") || origin != u.Scheme+"://"+u.Host || events == nil {
		return nil, errors.New("set each public origin such as https://www.example.org without a trailing slash and provide an event writer")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil, errors.New("invalid public origin port")
		}
	}
	return &Collector{
		origin: strings.ToLower(origin), host: strings.ToLower(u.Host),
		now:    func() int64 { return time.Now().Unix() },
		routes: make(map[string]*capability),
		events: &eventLog{Encoder: json.NewEncoder(events)},
	}, nil
}

// NewReporting configures server-side uploads. The caller owns the shutdown
// function. Call it once after stopping the HTTP server.
func NewReporting(origin string, events io.Writer, key, proxy string) (*Collector, func(), error) {
	c, err := New(origin, events)
	if err != nil {
		return nil, nil, err
	}
	stop, err := startReporting([]*Collector{c}, key, proxy, os.Getenv("AOF_SENSOR_SECRET"))
	if err != nil {
		return nil, nil, err
	}
	return c, stop, nil
}

// Sites routes the reserved prefix to an exact, preconfigured Host. The map is
// immutable after startup. Each origin owns its page state and capacity.
type Sites struct {
	byHost map[string]*Collector
}

// NewSites shares one event log, proxy and AOF Tracker queue across origins.
// Live collectors load a persistent private secret when none is supplied.
// Call the returned function after stopping the HTTP server.
func NewSites(origins []string, events io.Writer, key, proxy, secret string) (*Sites, func(), error) {
	if len(origins) == 0 {
		return nil, nil, errors.New("set at least one -origin")
	}
	group := &Sites{byHost: make(map[string]*Collector, len(origins))}
	collectors := make([]*Collector, 0, len(origins))
	for _, origin := range origins {
		c, err := New(origin, events)
		if err != nil {
			return nil, nil, err
		}
		if group.byHost[c.host] != nil {
			return nil, nil, errors.New("each -origin needs a distinct host and port")
		}
		if len(collectors) > 0 {
			c.events = collectors[0].events
		}
		group.byHost[c.host] = c
		collectors = append(collectors, c)
	}
	stop, err := startReporting(collectors, key, proxy, secret)
	if err != nil {
		return nil, nil, err
	}
	return group, stop, nil
}

func startReporting(collectors []*Collector, key, proxy, secret string) (func(), error) {
	var ip netip.Addr
	if proxy != "" {
		var err error
		ip, err = netip.ParseAddr(proxy)
		if err != nil {
			return nil, errors.New("invalid AOF_PROXY_IP")
		}
	}
	sender, err := tracker.New(key, "aof-js")
	if err != nil {
		return nil, err
	}
	// Preserve the original single-origin per-IP token behavior. The separate
	// inventory key stays stable when adding a second site or rotating an API key.
	inventorySecret := secret
	if sender != nil && inventorySecret == "" {
		inventorySecret, err = installationSecret()
		if err != nil {
			if len(collectors) > 1 {
				sender.Stop()
				return nil, fmt.Errorf("cannot load private multi-site secret, set AOF_SENSOR_SECRET or check the user config directory: %w", err)
			}
			log.Print("AOF site sync unavailable, set AOF_SENSOR_SECRET or check the user config directory")
		}
		if len(collectors) > 1 {
			secret = inventorySecret
		}
	}
	origins := make([]string, 0, len(collectors))
	for _, c := range collectors {
		origins = append(origins, c.origin)
		c.proxy = ip.Unmap()
		c.sender = sender
		if sender == nil || secret == "" {
			continue
		}
		// Keep legacy single-site tokens. A site's multi-site key is independent
		// of flag order, neighboring sites, API credentials and request headers.
		c.sensorKey = []byte(secret)
		if len(collectors) > 1 {
			mac := hmac.New(sha256.New, c.sensorKey)
			mac.Write([]byte("aof-js/site/v1\x00" + c.origin))
			c.sensorKey = mac.Sum(nil)
		}
	}
	stopSync := sender.SyncSites(inventorySecret, origins)
	return func() { stopSync(); sender.Stop() }, nil
}

func (s *Sites) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c := s.byHost[strings.ToLower(r.Host)]
	if c == nil {
		w.Header().Set("Cache-Control", "private, no-store")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	c.ServeHTTP(w, r)
}

func (s *Sites) Sweep() {
	for _, c := range s.byHost {
		c.Sweep()
	}
}

func (c *Collector) peer(r *http.Request) netip.Addr {
	a, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	ip := a.Addr().Unmap()
	if c.proxy.IsValid() && ip == c.proxy {
		ip, _ = netip.ParseAddr(r.Header.Get("X-Real-IP"))
	}
	return ip.Unmap()
}

func random(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (c *Collector) prune(now int64, bound int) {
	for c.pages.Len() > 0 {
		front := c.pages.Front()
		p := front.Value.(*page)
		if c.pages.Len() <= bound && now >= p.started && now-p.started < site.Window {
			break
		}
		c.pages.Remove(front)
		for _, k := range p.keys {
			delete(c.routes, k)
		}
	}
}

// Sweep releases expired entries on otherwise idle collectors. Expiry is
// checked synchronously on every access, even without this maintenance call.
func (c *Collector) Sweep() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(c.now(), limit)
}
func (c *Collector) issue(now int64, channel string) *page {
	c.prune(now, limit-1)
	p := &page{source: random(12), started: now, channel: channel}
	c.pages.PushBack(p)
	return p
}
func (c *Collector) grant(p *page, kind string) string {
	key := random(16)
	path := kind + "/" + key
	p.keys = append(p.keys, path)
	c.routes[path] = &capability{p: p}
	return key
}

// Markup is the optional server-rendered alternative to Tag. Generate once
// per response and do not cache the finished HTML between visitors.
func (c *Collector) Markup() template.HTML {
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.issue(c.now(), "html")
	view, link := c.grant(p, "view"), c.grant(p, "links")
	return tag(view) + template.HTML(`<template><a referrerpolicy="no-referrer" href="`+Prefix+"links/"+link+`">Index</a></template>`)
}

type receipt struct {
	Runtime  string `json:"runtime"`
	Link     string `json:"link,omitempty"`
	Activity string `json:"activity"`
	Misses   string `json:"misses"`
}

type event struct {
	site.Event
	Scope   string `json:"scope"`
	Channel string `json:"channel"`
}

func encode(v any) []byte { b, _ := json.Marshal(v); return b }

func pagePeer(p *page, peer netip.Addr) string {
	if !peer.IsValid() {
		return ""
	}
	digest := sha256.Sum256([]byte(p.source + "|" + peer.String()))
	return hex.EncodeToString(digest[:])
}

// step is the only operation that advances state. Call with mu held. The
// server selects the route, method, status and score from the issued path.
func (c *Collector) step(path, kind string, now int64, peer netip.Addr, h http.Header) (int, []byte, *event) {
	c.prune(now, limit)
	var p *page
	var cap *capability
	var body []byte
	var observed site.Observation
	if kind == "open" {
		p = c.issue(now, "script")
	} else {
		cap = c.routes[path]
		if cap == nil {
			return 404, nil, nil
		}
		p = cap.p
		if p.proof != nil && kind != "activity" && kind != "misses" && kind != "view" && p.proof.Owner != pagePeer(p, peer) {
			return 404, nil, nil
		}
		if cap.used {
			if kind == "export" {
				return 403, nil, nil
			}
			if kind == "preview" && h.Get("X-Catalog-Token") != p.proof.Token {
				return 403, nil, nil
			}
			if len(cap.answer) == 0 {
				return 204, nil, nil
			}
			return 200, cap.answer, nil
		}
	}
	owner := pagePeer(p, peer)
	if kind == "open" || kind == "view" {
		if p.proof == nil {
			p.proof = site.NewProof(owner, now)
		}
	}
	presented, complete := false, false
	switch kind {
	case "open", "view":
		r := receipt{Runtime: Prefix + "runtime/" + c.grant(p, "runtime"), Activity: c.grant(p, "activity"), Misses: c.grant(p, "misses")}
		if kind == "open" {
			r.Link = c.grant(p, "links")
		}
		body = encode(r)
		observed = site.Observation{Method: "POST", Route: "view", Status: 200, Path: 1}
	case "activity":
		observed = site.Observation{Method: "POST", Route: "activity", Status: 204, Path: 2}
	case "misses":
		observed = site.Observation{Method: "POST", Route: "browser_misses", Status: 204, Path: 5}
	case "links":
		body = encode(map[string]string{"manifest": Prefix + "manifest/" + c.grant(p, "manifest")})
		observed = site.Observation{Method: "GET", Route: "archive", Status: 200, Path: 3}
	case "manifest":
		body = encode(map[string]any{"items": []string{}})
		if p.proof != nil {
			body = encode(map[string]any{"items": []string{}, "record": p.proof.Discover(now)})
		}
		observed = site.Observation{Method: "GET", Route: "manifest", Status: 200, Path: 4}
	case "runtime":
		body = []byte(p.proof.Script(Prefix + "preview/" + c.grant(p, "preview")))
		observed = site.Observation{Method: "GET", Route: "runtime", Status: 200, Path: 6}
	case "preview":
		if !p.proof.Present(owner, h.Get("X-Catalog-Token"), now) {
			return 403, nil, nil
		}
		presented = true
		body = encode(site.Preview(Prefix + "export/" + c.grant(p, "export")))
		observed = site.Observation{Method: "POST", Route: "preview", Status: 200, Path: 7}
	case "export":
		complete = p.proof.Complete(owner, h.Get("X-Catalog-Token"), h.Get("X-Record-ID"), now)
		if !complete {
			return 403, nil, nil
		}
		observed = site.Observation{Method: "POST", Route: "export", Status: 403, Path: 8}
	default:
		return 404, nil, nil
	}
	if cap != nil {
		cap.used = true
		cap.answer = body
	}
	observed.Time = now
	e := p.state.Observe(observed)
	e.Source = p.source
	if p.proof != nil {
		e.Decision(presented, complete, complete && (site.Crawler(peer) || c.sender.Suppressed(peer)))
		e.LocalOnly = e.Qualified && c.sender == nil
		p.proof.Note(kind, now, h.Get("User-Agent"))
		e.Behavior = p.proof.Fingerprint()
	}
	if e.Qualified {
		c.sender.Observe(peer, e, c.sensorKey)
	}
	// A browser assertion is unverified. It can open a review on its own,
	// but cannot increase another score or convert a review into an alert.
	if kind == "misses" {
		e.Reasons = append(e.Reasons, "unverified_browser_misses")
		if e.Score < 30 {
			e.Score = 30
			e.Level = "review"
			e.Escalated = p.state.Peak < 30
			p.state.Peak = max(p.state.Peak, e.Score)
		}
	}
	return observed.Status, body, &event{e, "page", p.channel}
}

func (c *Collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	path, ok := strings.CutPrefix(r.URL.Path, Prefix)
	if !ok || len(path) > 48 || r.URL.RawQuery != "" || r.URL.RawPath != "" {
		w.WriteHeader(404)
		return
	}
	from := r.Header.Get("Sec-Fetch-Site")
	origin := r.Header.Get("Origin")
	// A no-referrer same-origin POST may carry an opaque origin.
	if len(r.Header.Values("Origin")) > 1 || len(r.Header.Values("Sec-Fetch-Site")) > 1 ||
		!strings.EqualFold(r.Host, c.host) || (from != "" && from != "same-origin" && from != "none") ||
		(origin != "" && !strings.EqualFold(origin, c.origin) && !(origin == "null" && from == "same-origin")) {
		w.WriteHeader(403)
		return
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		w.WriteHeader(413)
		return
	}
	if path == "v1.js" {
		if r.Method != "GET" && r.Method != "HEAD" {
			h.Set("Allow", "GET, HEAD")
			w.WriteHeader(405)
			return
		}
		h.Set("Content-Type", "text/javascript; charset=utf-8")
		h.Set("Cache-Control", "private, no-cache")
		w.WriteHeader(200)
		if r.Method == "GET" {
			w.Write(client)
		}
		return
	}
	kind, _, _ := strings.Cut(path, "/")
	switch kind {
	case "open", "view", "activity", "misses":
		if kind == "open" && path != "open" {
			w.WriteHeader(404)
			return
		}
		if r.Method != "POST" {
			h.Set("Allow", "POST")
			w.WriteHeader(405)
			return
		}
		if r.Header.Get("X-Page-Event") != "1" {
			w.WriteHeader(403)
			return
		}
	case "preview", "export":
		if r.Method != "POST" {
			h.Set("Allow", "POST")
			w.WriteHeader(405)
			return
		}
		if len(r.Header.Values("X-Catalog-Token")) != 1 || len(r.Header.Values("X-Record-ID")) > 1 {
			w.WriteHeader(403)
			return
		}
	case "links", "manifest", "runtime":
		if r.Method != "GET" && r.Method != "HEAD" {
			h.Set("Allow", "GET, HEAD")
			w.WriteHeader(405)
			return
		}
	default:
		w.WriteHeader(404)
		return
	}
	if r.Method == "HEAD" || strings.Contains(strings.ToLower(r.Header.Get("Sec-Purpose")+" "+r.Header.Get("Purpose")), "prefetch") {
		w.WriteHeader(204)
		return
	}
	c.mu.Lock()
	status, body, e := c.step(path, kind, c.now(), c.peer(r), r.Header)
	c.mu.Unlock()
	if e != nil {
		site.Attribute(&e.Event, r.UserAgent())
		c.events.Lock()
		err := c.events.Encode(e)
		c.events.Unlock()
		if err != nil {
			w.WriteHeader(503)
			return
		}
	}
	if kind == "runtime" {
		h.Set("Content-Type", "text/javascript; charset=utf-8")
	} else {
		h.Set("Content-Type", "application/json")
	}
	w.WriteHeader(status)
	if len(body) > 0 {
		w.Write(body)
	}
}
