package site

// Window bounds correlation and the lifetime of any issued references.
const Window = 600
const history = 64

type State struct {
	Started int64
	Issued  uint8
	Recent  []Observation
	Peak    int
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
	LocalOnly bool     `json:"local_only,omitempty"`
	Behavior  string   `json:"behavior,omitempty"`
	Qualified bool     `json:"qualified,omitempty"`
	Time      int64    `json:"time"`
	Source    string   `json:"source"`
	Site      int      `json:"site"`
	Method    string   `json:"method"`
	Route     string   `json:"route"`
	Status    int      `json:"status"`
	Score     int      `json:"score"`
	Level     string   `json:"level"`
	Escalated bool     `json:"escalated,omitempty"`
	Reasons   []string `json:"reasons,omitempty"`
	Browser   string   `json:"browser,omitempty"`
	Claim     string   `json:"unverified_product,omitempty"`
}

func (s *State) ResetIfExpired(now int64) {
	if s.Started == 0 || now-s.Started >= Window || now < s.Started {
		*s = State{Started: now}
	}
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

// Observe also accepts anonymized historical metadata. It has no dependencies
// on the request handler, a known scanner signature, or a browser identity.
func (s *State) Observe(o Observation) Event {
	s.ResetIfExpired(o.Time)
	e := Event{Time: o.Time, Method: o.Method, Route: o.Route, Status: o.Status}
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
	var archive, feed, follow, ready, active bool
	for _, r := range s.Recent {
		age := o.Time - r.Time
		if age >= 60 {
			continue
		}
		switch r.Route {
		case "archive":
			archive = true
		case "feed":
			feed = true
		case "manifest":
			follow = true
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
	// Passive traffic can trigger local review only.
	e.Score = min(55, e.Score)
	e.Level = level(e.Score)
	e.Escalated = level(s.Peak) != e.Level && e.Score > s.Peak
	s.Peak = max(e.Score, s.Peak)
	return e
}
