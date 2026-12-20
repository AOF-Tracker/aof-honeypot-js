package site

import (
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
)

//go:embed crawlers.json
var snapshot []byte

var crawlers = func() []netip.Prefix {
	var data struct{ Prefixes []string }
	if json.Unmarshal(snapshot, &data) != nil || len(data.Prefixes) == 0 {
		panic("invalid crawler list")
	}
	out := make([]netip.Prefix, 0, len(data.Prefixes))
	for _, p := range data.Prefixes {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// Crawler uses the connection address, never a user-agent assertion.
func Crawler(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range crawlers {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func nonce(n int) []byte { b := make([]byte, n); rand.Read(b); return b }

// Proof holds synthetic values only. This is a random opaque canary with a
// JWT-shaped envelope. It is never signed with an application key or decoded.
type Proof struct {
	Owner, Token, Record          string
	Opened, Presented, Discovered int64
	Used, Excluded                bool
	Sequence, FirstClient         string
	Changed                       bool
	Last                          int64
}

func NewProof(owner string, now int64) *Proof {
	enc := base64.RawURLEncoding.EncodeToString
	id := hex.EncodeToString(nonce(12))
	claims := fmt.Sprintf("{\"aud\":\"catalog-preview\",\"scope\":\"read:public\",\"jti\":\"%s\",\"exp\":%d}", id, now+Window)
	return &Proof{Owner: owner, Opened: now, Token: enc([]byte("{\"alg\":\"HS256\",\"typ\":\"JWT\"}")) + "." + enc([]byte(claims)) + "." + enc(nonce(32)), Record: hex.EncodeToString(nonce(16))}
}

// No call site. This function exists only inside a decoy asset.
func (p *Proof) Script(path string) string {
	return fmt.Sprintf("\n(()=>{const t=%q;function preview(){return fetch(%q,{method:\"POST\",credentials:\"omit\",headers:{\"X-Catalog-Token\":t}})}})();", p.Token, path)
}
func (p *Proof) Discover(now int64) string {
	if p.Discovered == 0 {
		p.Discovered = now
	}
	return p.Record
}
func (p *Proof) Present(owner, token string, now int64) bool {
	if p == nil || owner == "" || p.Owner != owner || token == "" || token != p.Token || now < p.Opened || now-p.Opened >= Window {
		return false
	}
	if p.Presented == 0 {
		p.Presented = now
	}
	return true
}

// The operation is always denied. Only the first correctly joined attempt
// can qualify. Retry traffic cannot refresh either prerequisite.
func (p *Proof) Complete(owner, token, record string, now int64) bool {
	if p == nil || p.Used || p.Presented == 0 || p.Discovered == 0 || record == "" || record != p.Record ||
		owner == "" || owner != p.Owner || token != p.Token || now < max(p.Presented, p.Discovered) || now-p.Opened >= Window {
		return false
	}
	p.Used = true
	return now-min(p.Presented, p.Discovered) < 60
}

func Preview(next string) map[string]string {
	return map[string]string{"scope": "public", "export": next, "method": "POST", "access": "operator-only", "recordHeader": "X-Record-ID"}
}

// A framework name is an unverified claim. It cannot enable publication.
func (e *Event) Decision(presented, complete, excluded bool) {
	if presented {
		e.Reasons = append(e.Reasons, "decoy_token_used")
		e.Score = 75
		e.Level = "review"
	}
	if !complete {
		return
	}
	e.Reasons = append(e.Reasons, "decoy_token_used", "independent_record", "restricted_action")
	e.Score = 90
	e.Level = "alert"
	e.Escalated = true
	e.Qualified = true
	if excluded {
		e.Reasons = append(e.Reasons, "crawler_excluded")
		e.Level = "review"
		e.Escalated = false
		e.Qualified = false
	}
}

// Note retains only first milestones, coarse delays and a broad client class.
// A sequence is evidence about the interaction, not a stable visitor ID.
func (p *Proof) Note(route string, now int64, ua string) {
	var code string
	switch route {
	case "script", "runtime":
		code = "S"
	case "archive", "links":
		code = "L"
	case "manifest":
		code = "M"
	case "preview":
		code = "T"
	case "export":
		code = "X"
	default:
		return
	}
	if strings.Contains(p.Sequence, code) {
		return
	}
	client := "other"
	lower := strings.ToLower(ua)
	switch {
	case strings.Contains(lower, "mozilla/"):
		client = "browser"
	case strings.Contains(lower, "python"):
		client = "python"
	case strings.Contains(lower, "curl/"):
		client = "curl"
	case strings.Contains(lower, "go-http-client"):
		client = "go"
	case ua == "":
		client = "none"
	}
	if p.FirstClient == "" {
		p.FirstClient = client
	}
	if client != p.FirstClient {
		p.Changed = true
	}
	if p.Last != 0 {
		gap := "0"
		if now-p.Last >= 10 {
			gap = "2"
		} else if now-p.Last >= 2 {
			gap = "1"
		}
		p.Sequence += gap
	}
	p.Last = now
	p.Sequence += code
}
func (p *Proof) Fingerprint() string {
	if p.Sequence == "" {
		return ""
	}
	suffix := ""
	if p.Changed {
		suffix = "+"
	}
	return "v1/" + p.Sequence + "/" + p.FirstClient + suffix
}
