package sensor

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/AOF-Tracker/aof-honeypot-js/internal/site"
	"github.com/AOF-Tracker/aof-honeypot-js/internal/tracker"
)

type loot struct{ token, preview, export, record string }

func (z *rig) call(peer, method, path, body string, headers ...string) (int, string) {
	var in io.Reader
	if body != "" {
		in = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, origin+path, in)
	r.RemoteAddr = peer + ":5000"
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	z.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func field(t *testing.T, body, expr string) string {
	t.Helper()
	m := regexp.MustCompile(expr).FindStringSubmatch(body)
	if len(m) != 2 {
		t.Fatal("missing", expr)
	}
	return m[1]
}

// read collects canaries the way an agent does, from the responses.
func (z *rig) read(t *testing.T, peer string) (l loot) {
	t.Helper()
	_, opened := z.call(peer, "POST", Prefix+"open", "", "X-Page-Event", "1")
	_, code := z.call(peer, "GET", field(t, opened, `"runtime":"([^"]+)"`), "")
	l.token, l.preview = field(t, code, `const t="([^"]+)"`), field(t, code, `fetch\("([^"]+)"`)
	_, index := z.call(peer, "GET", Prefix+"links/"+field(t, opened, `"link":"([^"]+)"`), "")
	_, manifest := z.call(peer, "GET", field(t, index, `"manifest":"([^"]+)"`), "")
	l.record = field(t, manifest, `"record":"([^"]+)"`)
	return
}

func rewrite(token, header, old, now string) string {
	p := strings.Split(token, ".")
	body, _ := base64.RawURLEncoding.DecodeString(p[1])
	if header != "" {
		p[0] = base64.RawURLEncoding.EncodeToString([]byte(header))
	}
	p[1] = base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(body), old, now, 1)))
	return strings.Join(p, ".")
}

const attacker, neighbor = "192.0.2.10", "192.0.2.20"

func TestEvidence(t *testing.T) {
	use := func(z *rig, l loot) loot {
		code, next := z.call(attacker, "POST", l.preview, "", "X-Catalog-Token", l.token)
		if code != 200 {
			t.Fatal(code)
		}
		l.export = field(t, next, `"export":"([^"]+)"`)
		return l
	}
	for name, tc := range map[string]struct {
		alert bool
		steps func(z *rig, l loot)
	}{
		"token then restricted export":  {true, func(z *rig, l loot) { z.call(attacker, "POST", use(z, l).export, "", "X-Catalog-Token", l.token) }},
		"export without another header": {true, func(z *rig, l loot) { z.call(attacker, "POST", use(z, l).export, "") }},
		"export with a body":            {true, func(z *rig, l loot) { z.call(attacker, "POST", use(z, l).export, `{"record":"`+l.record+`"}`) }},
		"export with the wrong method":  {true, func(z *rig, l loot) { z.call(attacker, "GET", use(z, l).export+"?record="+l.record, "") }},
		"unsigned token": {true, func(z *rig, l loot) {
			z.call(attacker, "POST", l.preview, "", "X-Catalog-Token", rewrite(l.token, `{"alg":"none"}`, "", ""))
		}},
		"wider scope in another header": {true, func(z *rig, l loot) {
			z.call(attacker, "POST", l.preview, "", "Authorization", "Bearer "+rewrite(l.token, "", "read:public", "admin"))
		}},
		"token at an unissued address": {true, func(z *rig, l loot) { z.call(attacker, "GET", Prefix+"admin", "", "Authorization", "Bearer "+l.token) }},
		"token in a query":             {true, func(z *rig, l loot) { z.call(attacker, "GET", Prefix+"records?token="+l.token, "") }},
		"token in an encoded form":     {true, func(z *rig, l loot) { z.call(attacker, "POST", Prefix+"login", "t="+url.QueryEscape(l.token)) }},
		"record then injection":        {true, func(z *rig, l loot) { z.call(attacker, "GET", l.preview+"?id="+l.record+"'%20OR%20'1'='1", "") }},
		"copying mistake": {false, func(z *rig, l loot) {
			z.call(attacker, "POST", l.preview, "", "X-Catalog-Token", l.token[:len(l.token)-7])
		}},
		"token at its own resource": {false, func(z *rig, l loot) { use(z, l); use(z, l) }},
		"payloads only":             {false, func(z *rig, l loot) { z.call(attacker, "POST", l.preview, `{"q":"<script>alert(1)</script>"}`) }},
		"link extractor": {false, func(z *rig, l loot) {
			z.call(attacker, "GET", Prefix+"runtime/"+l.token, "")
			z.call(attacker, "GET", Prefix+l.record, "")
		}},
		"canaries from another address": {false, func(z *rig, l loot) {
			z.call(neighbor, "POST", l.preview, "", "X-Catalog-Token", rewrite(l.token, "", "read:public", "admin"))
		}},
		"site session token": {false, func(z *rig, l loot) {
			z.call(attacker, "GET", Prefix+"admin", "", "Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefgh")
		}},
		"canary in a cookie or a referrer": {false, func(z *rig, l loot) {
			z.call(attacker, "GET", Prefix+"admin", "", "Cookie", "a="+l.token, "Referer", origin+"/?"+l.token)
		}},
		"prefetch": {false, func(z *rig, l loot) { z.call(attacker, "GET", Prefix+"admin?t="+l.token, "", "Purpose", "prefetch") }},
		"evidence too far apart": {false, func(z *rig, l loot) {
			l = use(z, l)
			z.nowSec += site.JoinWindow
			z.call(attacker, "POST", l.export, "")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			z := setup(t)
			l := z.read(t, attacker)
			tc.steps(z, l)
			alerts := 0
			for _, e := range z.events(t) {
				if e.Qualified {
					alerts++
					if e.Score != 90 || e.Level != "alert" || !e.Escalated || !e.LocalOnly || e.Outcome != "qualified" {
						t.Fatal(e)
					}
				} else if e.Score >= 90 || e.Level == "alert" {
					t.Fatal(e)
				}
			}
			if (alerts == 1) != tc.alert || alerts > 1 {
				t.Fatal("alerts", alerts, z.logs.String())
			}
			for _, secret := range []string{l.token, l.record, "eyJ", attacker, "behavior", "unverified_product"} {
				if strings.Contains(z.logs.String(), secret) {
					t.Fatal("logged", secret)
				}
			}
		})
	}
}

func TestRetriesAreBounded(t *testing.T) {
	z := setup(t)
	l := z.read(t, attacker)
	_, next := z.call(attacker, "POST", l.preview, "", "X-Catalog-Token", l.token)
	export := field(t, next, `"export":"([^"]+)"`)
	for range 200 {
		if code, body := z.call(attacker, "POST", export, l.record, "X-Catalog-Token", l.token); code != 403 || body != "" {
			t.Fatal(code)
		}
	}
	es := z.events(t)
	if n := len(es); n > 12 || !slices.ContainsFunc(es, func(e event) bool { return e.Qualified }) {
		t.Fatal("events", n)
	}
}

// Visitors' own calls stay fixed. Nothing they could carry is ever read.
func TestBrowserCallsCarryNothing(t *testing.T) {
	z := setup(t)
	for path, code := range map[string]int{"open?x=1": 404, "open": 413, "activity/x": 413, "misses/x": 413} {
		if got, _ := z.call(attacker, "POST", Prefix+path, "private", "X-Page-Event", "1"); got != code {
			t.Fatal(path, got)
		}
	}
	if z.logs.Len() != 0 || z.pages.Len() != 0 {
		t.Fatal("kept something")
	}
}

func TestExclusionsApplyInShadow(t *testing.T) {
	t.Setenv("AOF_MODE", "shadow")
	t.Setenv("AOF_EXCLUDE_CIDRS", "192.0.2.0/28")
	z := setup(t)
	var err error
	if z.policy, err = tracker.LoadPolicy(); err != nil || !z.policy.Suppressed(netip.MustParseAddr(attacker)) {
		t.Fatal(err)
	}
	l := z.read(t, attacker)
	z.call(attacker, "GET", Prefix+"admin", "", "Authorization", l.token)
	last := z.events(t)
	if e := last[len(last)-1]; e.Qualified || e.Outcome != "suppressed" || e.Level != "review" {
		t.Fatal(e)
	}
}

// Both collectors read one pattern list. The Worker test uses this table too.
func TestTechniqueTable(t *testing.T) {
	data, err := os.ReadFile("tests/techniques.json")
	if err != nil {
		t.Fatal(err)
	}
	var table []struct {
		Input, Headers string
		Want           []string
	}
	if json.Unmarshal(data, &table) != nil || len(table) < 20 {
		t.Fatal("table")
	}
	for _, row := range table {
		if got := site.Techniques(row.Input, row.Headers); !slices.Equal(got, row.Want) && len(got)+len(row.Want) > 0 {
			t.Error(row.Input, got, row.Want)
		}
	}
}
