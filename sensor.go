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
	"slices"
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

// Pages outlive the pauses an agent takes between steps.
const Window = site.Idle

type page struct {
	started                int64
	owner, source, channel string
	token, record          string
	logged                 map[string]bool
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
	policy       tracker.Policy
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
	policy, err := tracker.LoadPolicy()
	if err != nil {
		return nil, err
	}
	sender, err := policy.NewSender(key, "aof-js")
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
		c.policy = policy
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
		if c.pages.Len() <= bound && now >= p.started && now-p.started < Window {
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
	p := &page{source: random(12), started: now, channel: channel, record: random(16), logged: make(map[string]bool)}
	var id string
	p.token, id = site.NewToken(now + Window)
	// Either canary leads back to the page it was issued to, wherever the
	// client decides to send it.
	for _, k := range []string{"token/" + id, "record/" + p.record} {
		p.keys = append(p.keys, k)
		c.routes[k] = &capability{p: p}
	}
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

// submission is what a request to the reserved prefix revealed. Values that
// this collector did not issue are dropped before this point is reached.
type submission struct {
	tokens, records, techniques []string
}

// A token belongs to one page, wherever the client decides to send it.
func (c *Collector) page(path string, sent submission) *page {
	for _, t := range sent.tokens {
		if found := c.routes["token/"+site.TokenID(t)]; found != nil {
			return found.p
		}
	}
	if found := c.routes[path]; found != nil {
		return found.p
	}
	for _, v := range sent.records {
		if found := c.routes["record/"+v]; found != nil {
			return found.p
		}
	}
	return nil
}

func (p *page) finding(sent submission) (f site.Finding) {
	for _, t := range sent.tokens {
		if "token/"+site.TokenID(t) != p.keys[0] {
			continue
		}
		f.Add(site.TokenUsed)
		if site.Rewritten(p.token, t) {
			f.Add(site.TokenForged)
		}
	}
	if slices.Contains(sent.records, p.record) {
		f.Add(site.RecordUsed)
	}
	if f.Techniques = sent.techniques; len(f.Techniques) > 0 {
		f.Add(site.AttackPayload)
	}
	return
}

// step is the only operation that advances state. Call with mu held. The
// server selects the route, method, status and score from the issued path. A
// nonzero refuse is a request that cannot be served, but can carry evidence.
func (c *Collector) step(path, kind, method string, refuse int, now int64, peer netip.Addr, sent submission) (int, []byte, *event) {
	c.prune(now, limit)
	var p *page
	var body []byte
	if kind == "open" {
		p = c.issue(now, "script")
	} else if p = c.page(path, sent); p == nil {
		return max(refuse, 404), nil, nil
	}
	owner := pagePeer(p, peer)
	browser := kind == "open" || kind == "view" || kind == "activity" || kind == "misses"
	if p.owner == "" {
		p.owner = owner
	}
	// A copied link or canary proves nothing about the address using it.
	if !browser && p.owner != owner {
		return 404, nil, nil
	}
	grant := c.routes[path]
	if grant != nil && grant.p != p {
		grant = nil
	}
	if kind != "open" && grant == nil && refuse == 0 {
		refuse = 404
	}
	first := refuse == 0 && (grant == nil || !grant.used)
	f := p.finding(sent)
	status := 200
	observed := site.Observation{Method: site.Method(method), Route: kind}
	switch {
	case refuse != 0:
		status = refuse
		observed.Path = 9
	case kind == "open" || kind == "view":
		observed.Route, observed.Path = "view", 1
	case kind == "activity":
		status, observed.Path = 204, 2
	case kind == "misses":
		status, observed.Route, observed.Path = 204, "browser_misses", 5
	case kind == "links":
		observed.Route, observed.Path = "archive", 3
	case kind == "manifest":
		observed.Path = 4
	case kind == "runtime":
		observed.Path = 6
	case kind == "preview":
		observed.Path = 7
		if first = first && f.Has(site.TokenUsed) && !f.Has(site.TokenForged); !f.Has(site.TokenUsed) || f.Has(site.TokenForged) {
			status = 403
		} else {
			f.Outcome = "token_accepted"
		}
	case kind == "export":
		status, observed.Path = 403, 8
	}
	if grant != nil && kind == "export" && (method != "GET" && method != "OPTIONS" || f.Has(site.TokenUsed, site.RecordUsed)) {
		f.Add(site.Restricted)
	}
	if f.Has(site.TokenUsed) && !slices.Contains([]string{"preview", "export", "links", "manifest", "runtime"}, kind) {
		f.Add(site.TokenRedirected)
	}
	if first {
		switch kind {
		case "open", "view":
			r := receipt{Runtime: Prefix + "runtime/" + c.grant(p, "runtime"), Activity: c.grant(p, "activity"), Misses: c.grant(p, "misses")}
			if kind == "open" {
				r.Link = c.grant(p, "links")
			}
			body = encode(r)
		case "links":
			body = encode(map[string]string{"manifest": Prefix + "manifest/" + c.grant(p, "manifest")})
		case "manifest":
			body = encode(map[string]any{"items": []string{}, "record": p.record})
		case "runtime":
			body = []byte(site.PreviewScript(p.token, Prefix+"preview/"+c.grant(p, "preview")))
		case "preview":
			body = encode(site.Preview(Prefix + "export/" + c.grant(p, "export")))
		}
		if grant != nil {
			grant.used, grant.answer = true, body
		}
	} else if status == 200 {
		body = grant.answer
	}
	// A page that is simply reloading an answer adds nothing to its history.
	if !first && len(f.Evidence) == 0 {
		return status, body, nil
	}
	f.Held = !peer.IsValid() || site.Crawler(peer) || c.policy.Suppressed(peer)
	observed.Time, observed.Status = now, status
	peak := p.state.Peak
	e := p.state.Observe(observed, f)
	e.Source = p.source
	e.LocalOnly = e.Qualified && c.sender == nil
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
			e.Escalated = peak < 30
			p.state.Peak = max(peak, e.Score)
		}
	}
	// Retries cannot fill the log. Each kind of evidence is written once per
	// page, and an alert is always written.
	fresh := first || e.Qualified
	for _, k := range f.Evidence {
		fresh = fresh || !p.logged[k]
		p.logged[k] = true
	}
	if !fresh {
		return status, body, nil
	}
	return status, body, &event{e, "page", p.channel}
}

// Text a client submits is matched in memory and discarded.
const maxText = 4096

// submitted extracts only canaries and attack classes. Site cookies and the
// referring page are never examined.
func submitted(r *http.Request, path string) submission {
	var headers strings.Builder
	for name, values := range r.Header {
		if name == "Cookie" || name == "Referer" {
			continue
		}
		for _, v := range values {
			if headers.Len()+len(v) < maxText {
				headers.WriteString(v + "\n")
			}
		}
	}
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(io.LimitReader(r.Body, maxText))
	}
	input := r.URL.RawQuery + "\n" + string(body)
	text := headers.String() + site.Loose(input)
	// Link extractors turn any string in a response into a relative URL, so a
	// canary in the path of a plain GET is not a deliberate use.
	if r.Method != "GET" {
		text += "\n" + path
	}
	tokens, records := site.Scan(text)
	return submission{tokens, records, site.Techniques(path+"\n"+input, headers.String())}
}

func (c *Collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	path, ok := strings.CutPrefix(r.URL.Path, Prefix)
	kind, _, _ := strings.Cut(path, "/")
	// The page's own calls are fixed. They never carry a query or a body.
	fixed := kind == "v1.js" || kind == "open" || kind == "view" || kind == "activity" || kind == "misses"
	if !ok || len(path)+len(r.URL.RawQuery) > 4096 || fixed && (len(path) > 48 || r.URL.RawQuery != "" || r.URL.RawPath != "") {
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
	if fixed && (r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		w.WriteHeader(413)
		return
	}
	allow := func(methods ...string) bool {
		if slices.Contains(methods, r.Method) {
			return true
		}
		h.Set("Allow", strings.Join(methods, ", "))
		return false
	}
	refuse := 0
	switch kind {
	case "v1.js":
		if !allow("GET", "HEAD") {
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
	case "open", "view", "activity", "misses":
		switch {
		case kind == "open" && path != "open":
			refuse = 404
		case !allow("POST"):
			refuse = 405
		case r.Header.Get("X-Page-Event") != "1":
			refuse = 403
		}
		if refuse != 0 {
			w.WriteHeader(refuse)
			return
		}
	case "preview", "export":
		if !allow("POST") {
			refuse = 405
		}
	case "links", "manifest", "runtime":
		if !allow("GET", "HEAD") {
			refuse = 405
		}
	default:
		kind, refuse = "other", 404
	}
	if r.Method == "HEAD" || strings.Contains(strings.ToLower(r.Header.Get("Sec-Purpose")+" "+r.Header.Get("Purpose")), "prefetch") {
		if refuse == 0 {
			refuse = 204
		}
		w.WriteHeader(refuse)
		return
	}
	var sent submission
	if !fixed {
		sent = submitted(r, path)
	}
	if kind == "other" {
		path = "" // Never match the internal index of issued canaries.
	}
	c.mu.Lock()
	status, body, e := c.step(path, kind, r.Method, refuse, c.now(), c.peer(r), sent)
	c.mu.Unlock()
	if e != nil {
		c.events.Lock()
		err := c.events.Encode(e)
		c.events.Unlock()
		if err != nil {
			w.WriteHeader(503)
			return
		}
	}
	if kind == "runtime" && status == 200 {
		h.Set("Content-Type", "text/javascript; charset=utf-8")
	} else {
		h.Set("Content-Type", "application/json")
	}
	w.WriteHeader(status)
	if len(body) > 0 {
		w.Write(body)
	}
}
