package sensor

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
)

const origin = "https://shop.example"

type rig struct {
	*Collector
	logs   bytes.Buffer
	nowSec int64
}

func setup(t *testing.T) *rig {
	t.Helper()
	z := &rig{nowSec: 1800000000}
	c, err := New(origin, &z.logs)
	if err != nil {
		t.Fatal(err)
	}
	z.Collector = c
	c.now = func() int64 { return z.nowSec }
	return z
}
func (z *rig) send(method, path string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, origin+path, nil)
	if method == "POST" {
		r.Header.Set("X-Page-Event", "1")
	}
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	z.ServeHTTP(w, r)
	return w
}
func (z *rig) bootstrap(t *testing.T) receipt {
	t.Helper()
	w := z.send("POST", Prefix+"open")
	var r receipt
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil || len(r.Link) != 32 || len(r.Activity) != 32 || len(r.Misses) != 32 {
		t.Fatal("invalid allocation")
	}
	return r
}
func (z *rig) events(t *testing.T) []event {
	t.Helper()
	var result []event
	d := json.NewDecoder(bytes.NewReader(z.logs.Bytes()))
	for d.More() {
		var e event
		if err := d.Decode(&e); err != nil {
			t.Fatal(err)
		}
		result = append(result, e)
	}
	return result
}
func TestScopedFlow(t *testing.T) {
	z := setup(t)
	r := z.bootstrap(t)
	url := Prefix + "links/" + r.Link
	follow := func() string {
		w := z.send("GET", url, "Referer", origin+"/private", "Cookie", "private=value")
		var v map[string]string
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil || !strings.HasPrefix(v["manifest"], Prefix+"manifest/") {
			t.Fatal(w.Code)
		}
		return v["manifest"]
	}
	for _, w := range []*httptest.ResponseRecorder{z.send("HEAD", url), z.send("GET", url, "Sec-Purpose", "prefetch"), z.send("GET", url, "Purpose", "prefetch")} {
		if w.Code != 204 || w.Body.Len() != 0 {
			t.Fatal(w.Code)
		}
	}
	if len(z.events(t)) != 1 {
		t.Fatal("prefetch changed state")
	}
	other := z.bootstrap(t)
	manifest := follow()
	if manifest != follow() {
		t.Fatal("replay changed reference")
	}
	if w := z.send("GET", manifest); w.Code != 200 || !strings.Contains(w.Body.String(), `"record"`) {
		t.Fatal("manifest")
	}
	z.send("GET", manifest)
	z.send("POST", Prefix+"activity/"+other.Activity)
	es := z.events(t)
	if len(es) != 5 || es[0].Score != 0 || es[2].Score != 35 || es[3].Score != 55 || es[4].Score != 0 {
		t.Fatal(es)
	}
	if es[0].Source != es[3].Source || es[3].Source == es[4].Source || !es[2].Escalated || es[3].Escalated || es[3].Qualified {
		t.Fatal("incorrect grouping")
	}
	for _, word := range []string{"private", origin, r.Link, manifest, other.Activity} {
		if strings.Contains(z.logs.String(), word) {
			t.Fatal("sensitive data in log")
		}
	}
}
func TestClientReportCannotRaiseAlert(t *testing.T) {
	z := setup(t)
	r := z.bootstrap(t)
	m := Prefix + "misses/" + r.Misses
	z.send("POST", m)
	z.send("POST", m)
	z.send("GET", Prefix+"links/"+r.Link)
	es := z.events(t)
	if len(es) != 3 || es[1].Level != "review" || !es[1].Escalated || es[2].Score != 35 || es[2].Escalated {
		t.Fatal(es)
	}
}
func TestNoScriptAndExpiry(t *testing.T) {
	z := setup(t)
	markup := string(z.Markup())
	path := regexp.MustCompile(`href="([^"]+)"`).FindStringSubmatch(markup)[1]
	if z.send("GET", path).Code != 200 {
		t.Fatal("no script")
	}
	es := z.events(t)
	if len(es) != 1 || es[0].Browser != "" || es[0].Channel != "html" || es[0].Level != "review" {
		t.Fatal(es)
	}
	z.nowSec += Window
	if z.send("GET", path).Code != 404 || len(z.routes) != 0 {
		t.Fatal("expiry")
	}
}
func TestInvalidRequests(t *testing.T) {
	z := setup(t)
	for _, url := range []string{"", origin + "/", "javascript:example", "https://foo@shop.example", origin + "?key=secret"} {
		if _, err := New(url, &z.logs); err == nil {
			t.Fatal("accepted invalid origin")
		}
	}
	open := Prefix + "open"
	for _, w := range []*httptest.ResponseRecorder{
		z.send("GET", open), z.send("POST", open, "Origin", "https://other.example"),
		z.send("POST", open, "X-Page-Event", ""), z.send("POST", open, "Sec-Fetch-Site", "cross-site"),
		z.send("POST", open+"?private"), z.send("POST", open+"/extra"),
		z.send("GET", Prefix+"links/unissued"), z.send("POST", Prefix+"misses/unknown"),
	} {
		if w.Code < 400 || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatal(w.Code)
		}
	}
	req := httptest.NewRequest("POST", origin+open, strings.NewReader("never store this"))
	w := httptest.NewRecorder()
	z.ServeHTTP(w, req)
	if w.Code != 413 || z.pages.Len() != 0 || z.logs.Len() != 0 {
		t.Fatal("accepted an unexpected request")
	}
}
func TestConcurrentReplay(t *testing.T) {
	z := setup(t)
	r := z.bootstrap(t)
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			w := z.send("GET", Prefix+"links/"+r.Link)
			if w.Code != 200 {
				t.Error(w.Code)
			}
		})
	}
	wg.Wait()
	if len(z.events(t)) != 2 {
		t.Fatal("duplicate event")
	}
}
func TestBoundedState(t *testing.T) {
	z := setup(t)
	first := z.bootstrap(t)
	for range limit {
		z.Markup()
	}
	if len(z.routes) != 4*limit || z.pages.Len() != limit || z.send("GET", Prefix+"links/"+first.Link).Code != 404 {
		t.Fatal("eviction")
	}
	z.nowSec += Window + 1
	z.Sweep()
	if len(z.routes) > 0 || z.pages.Len() > 0 {
		t.Fatal("sweep")
	}
}
