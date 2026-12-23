package site

import (
	"encoding/base64"
	"regexp"
	"slices"
	"strings"
)

// An alert needs both halves. Comprehension means the client used a value it
// could only have learned by reading a response. Hostility means it attacked
// something. Scanners supply the second without the first. Browsers and
// crawlers supply neither. Names double as the reasons in local events.
const (
	TokenUsed       = "decoy_token_used"
	TokenForged     = "decoy_token_forged"
	TokenRedirected = "decoy_token_redirected"
	RecordUsed      = "independent_record"
	KeyUsed         = "documented_key_used"
	CredentialUsed  = "decoy_credential_used"
	Restricted      = "restricted_action"
	AttackPayload   = "attack_payload"
	SensitivePaths  = "sensitive_paths"
	Guessing        = "credential_guessing"
	// Context only. Neither of these can contribute to an alert.
	CanaryInPath = "canary_in_path"
	CanaryShared = "canary_shared"
)

var comprehension = []string{TokenUsed, TokenForged, RecordUsed, KeyUsed, CredentialUsed}

// Editing an issued token, or logging in with a password from an exposed
// file, shows understanding and intent in a single request.
var hostility = []string{TokenForged, TokenRedirected, CredentialUsed, Restricted, AttackPayload, SensitivePaths, Guessing}

// Evidence from the two halves must fall within this many seconds. The same
// period separates repeat alerts from one source.
const JoinWindow = 600

// Finding is what a single request revealed. It never holds submitted values.
type Finding struct {
	Evidence, Techniques []string
	Outcome              string
	Held                 bool
}

func (f *Finding) Add(kind string) {
	if !slices.Contains(f.Evidence, kind) {
		f.Evidence = append(f.Evidence, kind)
	}
}

func (f *Finding) Has(kinds ...string) bool {
	return slices.ContainsFunc(kinds, func(k string) bool { return slices.Contains(f.Evidence, k) })
}

// Ledger remembers when each kind of evidence was last seen for one source.
type Ledger struct {
	Seen    map[string]int64 `json:",omitempty"`
	Alerted int64            `json:",omitempty"`
	Held    bool             `json:",omitempty"`
}

// Record returns every kind that joined when the evidence is complete.
func (l *Ledger) Record(now int64, kinds []string) []string {
	if len(kinds) == 0 {
		return nil
	}
	if l.Seen == nil {
		l.Seen = make(map[string]int64)
	}
	for _, k := range kinds {
		l.Seen[k] = now
	}
	recent := func(group []string) (out []string) {
		for _, k := range group {
			if at, ok := l.Seen[k]; ok && now >= at && now-at < JoinWindow {
				out = append(out, k)
			}
		}
		return
	}
	read, attack := recent(comprehension), recent(hostility)
	if len(read) == 0 || len(attack) == 0 {
		return nil
	}
	for _, k := range attack {
		if !slices.Contains(read, k) {
			read = append(read, k)
		}
	}
	return read
}

var (
	tokenShape = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?`)
	valueShape = regexp.MustCompile(`[0-9a-f]{32,}`)
	basicShape = regexp.MustCompile(`(?i)\bbasic\s+([A-Za-z0-9+/]{4,}={0,2})`)
)

// Scan extracts the only shapes a canary can have. The bound keeps a request
// stuffed with lookalikes from becoming expensive.
func Scan(text string) (tokens, values []string) {
	const most = 8
	tokens = tokenShape.FindAllString(text, most)
	for _, v := range valueShape.FindAllString(text, 2*most) {
		if len(v) == 32 && len(values) < most {
			values = append(values, v)
		}
	}
	return
}

// Basic returns the decoded user and password pairs from a set of headers.
func Basic(headers string) (pairs []string) {
	for _, m := range basicShape.FindAllStringSubmatch(headers, 4) {
		if raw, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(m[1], "=")); err == nil {
			pairs = append(pairs, string(raw))
		}
	}
	return
}
