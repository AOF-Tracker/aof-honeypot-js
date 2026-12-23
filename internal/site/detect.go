package site

import (
	"hash/fnv"
	"slices"
)

// A source is forgotten after Idle quiet seconds, or Life seconds in total.
// Agents pause for minutes between steps, so the idle period is generous.
const (
	Idle    = 1800
	Life    = 14400
	history = 64
	burstOf = 60 // seconds of recent traffic used for rates and breadth
)

type State struct {
	Ledger
	Started, Last int64
	Recent        []Observation
	Peak          int
	// Short hashes of distinct sensitive paths, and rejected logins.
	Swept   []uint32 `json:",omitempty"`
	Guesses int      `json:",omitempty"`
	Since   int64    `json:",omitempty"`
}

type Observation struct {
	Time int64
	// The Worker serializes state through JSON. Keep all 64 bits across JS.
	Path          uint64 `json:",string"`
	Query         uint64 `json:",string"`
	Method, Route string
	Status        int
}

type Event struct {
	LocalOnly  bool     `json:"local_only,omitempty"`
	Qualified  bool     `json:"qualified,omitempty"`
	Time       int64    `json:"time"`
	Source     string   `json:"source"`
	Site       int      `json:"site"`
	Method     string   `json:"method"`
	Route      string   `json:"route"`
	Status     int      `json:"status"`
	Score      int      `json:"score"`
	Level      string   `json:"level"`
	Escalated  bool     `json:"escalated,omitempty"`
	Reasons    []string `json:"reasons,omitempty"`
	Techniques []string `json:"techniques,omitempty"`
	Browser    string   `json:"browser,omitempty"`
	Outcome    string   `json:"outcome,omitempty"`
}

func (s *State) Expire(now int64) {
	if s.Started == 0 || now-s.Last >= Idle || now-s.Started >= Life || now < s.Started {
		*s = State{Started: now}
	}
	s.Last = now
}

func Method(m string) string {
	switch m {
	case "GET", "POST", "HEAD", "OPTIONS", "PUT", "PATCH", "DELETE":
		return m
	default:
		return "OTHER"
	}
}

func level(score int) string {
	if score >= 90 {
		return "alert"
	}
	if score >= 30 {
		return "review"
	}
	return "observe"
}

// Sweep notes a request for a file that only an attacker would guess.
func (s *State) Sweep(path string, now int64, f *Finding) {
	if !Sensitive(path) {
		return
	}
	s.renew(now)
	h := fnv.New32a()
	h.Write([]byte(path))
	if id := h.Sum32(); len(s.Swept) < 3 && !slices.Contains(s.Swept, id) {
		s.Swept = append(s.Swept, id)
	}
	if len(s.Swept) >= 3 {
		f.Add(SensitivePaths)
	}
}

// Guess notes a rejected login. A single mistake is not evidence.
func (s *State) Guess(now int64, f *Finding) {
	s.renew(now)
	s.Guesses++
	if s.Guesses >= 2 {
		f.Add(Guessing)
	}
}

func (s *State) renew(now int64) {
	if now-s.Since >= JoinWindow || now < s.Since {
		s.Swept, s.Guesses, s.Since = nil, 0, now
	}
}

// Observe scores one request. Metadata alone can only open a local review.
func (s *State) Observe(o Observation, f Finding) Event {
	s.Expire(o.Time)
	e := Event{Time: o.Time, Method: o.Method, Route: o.Route, Status: o.Status, Outcome: f.Outcome, Techniques: f.Techniques}
	s.passive(o, &e)
	s.judge(o.Time, f, &e)
	e.Level = level(e.Score)
	if e.Outcome == "suppressed" {
		e.Level = "review"
	}
	e.Escalated = e.Qualified || (e.Level != level(s.Peak) && e.Score > s.Peak && e.Outcome != "suppressed")
	s.Peak = max(s.Peak, e.Score)
	return e
}

func (s *State) judge(now int64, f Finding, e *Event) {
	s.Held = s.Held || f.Held
	joined := s.Record(now, f.Evidence)
	for _, k := range f.Evidence {
		if !slices.Contains(e.Reasons, k) {
			e.Reasons = append(e.Reasons, k)
		}
	}
	canary := f.Has(TokenUsed, TokenForged, TokenRedirected, RecordUsed, KeyUsed, CredentialUsed, Restricted, CanaryInPath, CanaryShared)
	switch {
	case canary:
		e.Score = 75
	case f.Has(AttackPayload, SensitivePaths, Guessing):
		e.Score = 70
	}
	if joined == nil {
		if canary && e.Outcome == "" {
			e.Outcome = "evidence_incomplete"
		}
		return
	}
	if s.Alerted != 0 && now-s.Alerted < JoinWindow {
		if canary {
			e.Outcome = "replay"
		}
		return
	}
	for _, k := range joined {
		if !slices.Contains(e.Reasons, k) {
			e.Reasons = append(e.Reasons, k)
		}
	}
	// Start over, so a later alert needs fresh evidence of both kinds.
	s.Alerted, s.Seen = now, nil
	e.Score = 90
	if s.Held {
		e.Reasons = append(e.Reasons, "source_excluded")
		e.Outcome = "suppressed"
		return
	}
	e.Outcome = "qualified"
	e.Qualified = true
}

// passive has no dependency on request content, a known scanner signature or
// a client name.
func (s *State) passive(o Observation, e *Event) {
	if o.Method != "HEAD" && o.Route != "prefetch" {
		if len(s.Recent) >= history {
			copy(s.Recent, s.Recent[1:])
			s.Recent = s.Recent[:history-1]
		}
		s.Recent = append(s.Recent, o)
	}
	paths, misses, methods := map[uint64]bool{}, map[uint64]bool{}, map[string]bool{}
	queries := map[uint64]map[uint64]bool{}
	maxQueries, errors, burst := 0, 0, 0
	var archive, feed, follow, opened, ready, active bool
	for _, r := range s.Recent {
		age := o.Time - r.Time
		if age >= burstOf {
			continue
		}
		switch r.Route {
		case "archive":
			archive = true
		case "feed":
			feed = true
		case "manifest":
			follow = true
		case "config":
			opened = true
		case "view":
			ready = true
			continue
		case "activity":
			active = true
			continue
		case "script":
			continue
		}
		paths[r.Path] = true
		methods[r.Method] = true
		if r.Status == 404 {
			misses[r.Path] = true
		}
		if r.Status >= 400 && r.Status < 500 {
			errors++
		}
		if age < 5 {
			burst++
		}
		if r.Query != 0 {
			if queries[r.Path] == nil {
				queries[r.Path] = map[uint64]bool{}
			}
			queries[r.Path][r.Query] = true
			maxQueries = max(maxQueries, len(queries[r.Path]))
		}
	}
	if ready {
		e.Browser = "rendered"
	}
	if active {
		e.Browser = "interaction"
	}
	add := func(n int, reason string) { e.Score += n; e.Reasons = append(e.Reasons, reason) }
	if archive {
		add(35, "inactive_link")
	}
	if feed {
		add(35, "script_reference")
	}
	if follow {
		add(35, "linked_manifest")
	}
	if opened {
		add(35, "decoy_file_opened")
	}
	if len(misses) >= 6 {
		add(30, "distinct_misses")
	}
	if maxQueries >= 8 {
		add(30, "query_variation")
	}
	if errors >= 12 && (len(paths) >= 6 || maxQueries >= 8 || len(methods) >= 3) {
		add(30, "repeated_rejections")
	}
	if len(methods) >= 3 && errors >= 3 {
		add(20, "method_variation")
	}
	if len(paths) >= 16 {
		add(15, "path_breadth")
	}
	if burst >= 12 {
		add(15, "request_burst")
	}
	e.Score = min(55, e.Score)
}
