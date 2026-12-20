package sensor

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AOF-Tracker/aof-honeypot-js/internal/tracker"
)

const secondOrigin = "https://news.example:8443"

func TestOriginList(t *testing.T) {
	for _, origins := range [][]string{nil, {""}, {origin, origin}, {origin, "http://SHOP.example"},
		{origin, "https://*.example"}, {origin, secondOrigin + "/"}, {origin, "https://host.example:0"},
		{origin, "https://host.example:65536"}, {origin, "https://user@site.example"}, {origin, "https://a.example,b.example"}} {
		if _, stop, err := NewSites(origins, io.Discard, "", "", ""); err == nil {
			stop()
			t.Errorf("accepted %v", origins)
		}
	}
	for _, settings := range [][3]string{{"", "bad", ""}, {"bad", "", "secret"}} {
		if _, stop, err := NewSites([]string{origin, secondOrigin}, io.Discard, settings[0], settings[1], settings[2]); err == nil {
			stop()
			t.Error("invalid reporting settings")
		}
	}
}

func requestSite(t *testing.T, s *Sites, website, path, ip string, expected int, origins ...string) []byte {
	t.Helper()
	method := "GET"
	if path == "open" {
		method = "POST"
	}
	req := httptest.NewRequest(method, website+Prefix+path, nil)
	req.RemoteAddr = "127.0.0.1:2222"
	req.Header.Set("X-Real-IP", ip)
	req.Header.Set("X-Page-Event", "1")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	for _, v := range origins {
		req.Header.Add("Origin", v)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != expected || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected %d, got %d on %s", expected, w.Code, path)
	}
	return w.Body.Bytes()
}

func TestSitesAreIsolated(t *testing.T) {
	var logs bytes.Buffer
	s, stop, err := NewSites([]string{origin, secondOrigin}, &logs, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for _, unknown := range []string{"https://unknown.example", "https://news.example", origin + ":8443", origin + ".evil.example"} {
		requestSite(t, s, unknown, "v1.js", "", 403)
	}
	requestSite(t, s, origin, "open", "", 403, secondOrigin)
	requestSite(t, s, origin, "open", "", 403, origin, secondOrigin)
	if logs.Len() != 0 {
		t.Fatal("unexpected log for rejected request")
	}
	requestSite(t, s, "https://SHOP.example", "v1.js", "", 200)
	var ids receipt
	if err := json.Unmarshal(requestSite(t, s, origin, "open", "", 200, origin), &ids); err != nil {
		t.Fatal(err)
	}
	path := "links/" + ids.Link
	requestSite(t, s, secondOrigin, path, "", 404)
	requestSite(t, s, origin, path, "", 200)
	var wg sync.WaitGroup
	for range 16 {
		for _, website := range []string{origin, secondOrigin} {
			wg.Go(func() { requestSite(t, s, website, "open", "", 200, website) })
		}
	}
	wg.Wait()
	if lines := bytes.Split(bytes.TrimSpace(logs.Bytes()), []byte("\n")); len(lines) != 34 {
		t.Fatal("wrong combined event count")
	} else {
		for _, line := range lines {
			if !json.Valid(line) {
				t.Fatal("interleaved event log")
			}
		}
	}
	for _, c := range s.byHost {
		c.now = func() int64 { return 0 }
	}
	s.Sweep()
	for _, c := range s.byHost {
		if c.pages.Len() != 0 || len(c.routes) != 0 {
			t.Fatal("sweep missed site")
		}
	}
}

// These are local requests. The fake transport captures every AOF upload.
func TestSharedReports(t *testing.T) {
	original := http.DefaultTransport
	defer func() { http.DefaultTransport = original }()
	const secret = "local-private-secret"
	collect := func(origins []string, apiKey string, websites []string) []tracker.Report {
		t.Helper()
		capture := new(captureTransport)
		http.DefaultTransport = capture
		var logs bytes.Buffer
		s, stop, err := NewSites(origins, &logs, apiKey, "127.0.0.1", secret)
		if err != nil {
			t.Fatal(err)
		}
		var reports []tracker.Report
		func() {
			defer stop()
			if s.byHost["shop.example"].sender != s.byHost["news.example:8443"].sender {
				t.Fatal("expected one sender")
			}
			for i, website := range websites {
				ip := "1.1.1.1"
				if i == 3 {
					ip = "8.8.8.8"
				}
				var ids receipt
				if err := json.Unmarshal(requestSite(t, s, website, "open", ip, 200, website), &ids); err != nil {
					t.Fatal(err)
				}
				var link struct{ Manifest string }
				if err := json.Unmarshal(requestSite(t, s, website, "links/"+ids.Link, ip, 200), &link); err != nil {
					t.Fatal(err)
				}
				path := strings.TrimPrefix(link.Manifest, Prefix)
				other := origin
				if website == origin {
					other = secondOrigin
				}
				requestSite(t, s, other, path, ip, 404)
				var manifest struct{ Record string }
				if err := json.Unmarshal(requestSite(t, s, website, path, ip, 200), &manifest); err != nil {
					t.Fatal(err)
				}
				requestSite(t, s, website, path, ip, 200)
				code := string(requestSite(t, s, website, strings.TrimPrefix(ids.Runtime, Prefix), ip, 200))
				parts := regexp.MustCompile(`const t="([^"]+)";function preview\(\)\{return fetch\("([^"]+)"`).FindStringSubmatch(code)
				if len(parts) != 3 {
					t.Fatal("missing canary")
				}
				post := func(path, token, record string, status int) []byte {
					req := httptest.NewRequest("POST", website+path, nil)
					req.RemoteAddr = "127.0.0.1:2222"
					req.Header.Set("X-Real-IP", ip)
					req.Header.Set("X-Catalog-Token", token)
					req.Header.Set("X-Record-ID", record)
					w := httptest.NewRecorder()
					s.ServeHTTP(w, req)
					if w.Code != status {
						t.Fatalf("unexpected status %d", w.Code)
					}
					return w.Body.Bytes()
				}
				post(parts[2], "invalid", "", 403)
				var result struct{ Export string }
				if err := json.Unmarshal(post(parts[2], parts[1], "", 200), &result); err != nil {
					t.Fatal(err)
				}
				post(result.Export, parts[1], "wrong", 403)
				post(result.Export, parts[1], manifest.Record, 403)
				post(result.Export, parts[1], manifest.Record, 403)
				if strings.Contains(logs.String(), parts[1]) || strings.Contains(logs.String(), manifest.Record) {
					t.Fatal("private canary leaked")
				}
			}
		}()
		for _, body := range capture.bodies {
			if bytes.Contains(body, []byte("\"behavior\"")) || bytes.Contains(body, []byte("unverified_product")) {
				t.Fatal("attribution leaked")
			}
			var envelope struct{ Reports []tracker.Report }
			if err := json.Unmarshal(body, &envelope); err != nil {
				t.Fatal(err)
			}
			for _, v := range []string{"shop.example", "news.example", secret, apiKey, "eyJ"} {
				if bytes.Contains(body, []byte(v)) || strings.Contains(logs.String(), v) {
					t.Fatal("sensitive value exposed")
				}
			}
			reports = append(reports, envelope.Reports...)
		}
		if len(reports) != len(websites) {
			t.Fatalf("expected %d reports, got %d", len(websites), len(reports))
		}
		for _, r := range reports {
			if r.Confidence != 90 || len(r.SensorToken) != 64 || len(r.Tags) != 3 || r.Tags[2] != "aof-js" || strings.Contains(logs.String(), r.SensorToken) {
				t.Fatal("unexpected sensor report")
			}
		}
		return reports
	}
	first := collect([]string{origin, secondOrigin}, "aof_"+strings.Repeat("a", 64), []string{origin, secondOrigin, origin, origin})
	if first[0].Value != first[1].Value || first[0].SensorToken == first[1].SensorToken ||
		first[0].SensorToken != first[2].SensorToken || first[0].SensorToken == first[3].SensorToken {
		t.Fatal("expected stable per-site, per-IP tokens")
	}
	next := collect([]string{secondOrigin, "https://SHOP.example", "https://third.example"}, "aof_"+strings.Repeat("b", 64), []string{origin})
	if first[0].SensorToken != next[0].SensorToken {
		t.Fatal("token changed on restart, reorder or key rotation")
	}
}

func TestConfiguredSiteInventory(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"HOME", "XDG_CONFIG_HOME", "AppData"} {
		t.Setenv(name, dir)
	}
	original := http.DefaultTransport
	defer func() { http.DefaultTransport = original }()
	type snapshot struct {
		Collector string   `json:"collector_token"`
		Sites     []string `json:"site_tokens"`
	}
	syncSites := func(mode, key string, origins ...string) snapshot {
		t.Helper()
		t.Setenv("AOF_MODE", mode)
		capture := &captureTransport{synced: make(chan struct{})}
		http.DefaultTransport = capture
		_, stop, err := NewSites(origins, io.Discard, key, "", "")
		if err != nil {
			t.Fatal(err)
		}
		if mode == "live" && key != "" {
			select {
			case <-capture.synced:
			case <-time.After(3 * time.Second):
				stop()
				t.Fatal("no startup sync")
			}
		}
		stop()
		if len(capture.bodies) != 0 {
			t.Fatal("configuration generated an observation")
		}
		var result snapshot
		if mode == "shadow" || key == "" {
			if len(capture.inventories) != 0 {
				t.Fatal("disabled collector sent inventory")
			}
			return result
		}
		if len(capture.inventories) != 1 {
			t.Fatal("expected one inventory request")
		}
		raw := capture.inventories[0]
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(&result) != nil || len(result.Sites) != len(origins) || len(result.Collector) != 64 || bytes.Contains(raw, []byte("example")) || bytes.Contains(raw, []byte(key)) {
			t.Fatal("unexpected public data in inventory")
		}
		for _, token := range result.Sites {
			if len(token) != 64 || token == result.Collector {
				t.Fatal("invalid site token")
			}
		}
		return result
	}
	key := "aof_" + strings.Repeat("a", 64)
	syncSites("shadow", key, origin, secondOrigin)
	syncSites("live", "", origin, secondOrigin)
	one := syncSites("live", key, origin)
	two := syncSites("live", key, origin, secondOrigin)
	again := syncSites("live", "aof_"+strings.Repeat("b", 64), secondOrigin, "https://SHOP.example")
	if one.Collector != two.Collector || two.Collector != again.Collector || two.Sites[0] == two.Sites[1] ||
		(one.Sites[0] != two.Sites[0] && one.Sites[0] != two.Sites[1]) ||
		two.Sites[0] != again.Sites[0] || two.Sites[1] != again.Sites[1] {
		t.Fatal("site identity changed with list order, size, restart or key rotation")
	}
}
