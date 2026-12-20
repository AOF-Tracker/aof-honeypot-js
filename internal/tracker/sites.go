package tracker

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"sort"
	"time"
)

const sitesEndpoint = "https://aoftracker.org/api/v1/js-sites"

// This snapshot contains no request data. Use a separate domain for each
// token so neither a site token nor a collector token can sign observations.
func siteSnapshot(secret string, origins []string) []byte {
	token := func(name string) string {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte("aof-js/inventory/v1\x00" + name))
		return hex.EncodeToString(mac.Sum(nil))
	}
	sites := make([]string, len(origins))
	for i, origin := range origins {
		sites[i] = token("site\x00" + origin)
	}
	sort.Strings(sites)
	data, _ := json.Marshal(struct {
		Collector string   `json:"collector_token"`
		Sites     []string `json:"site_tokens"`
	}{token("collector"), sites})
	return data
}

// SyncSites sends the complete configuration once at startup, independently
// of the alert queue. Transient failures retry only while this process runs.
func (s *Sender) SyncSites(secret string, origins []string) func() {
	if s == nil || secret == "" {
		return func() {}
	}
	data := siteSnapshot(secret, origins)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for delay := time.Minute; ; delay = min(2*delay, time.Hour) {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, sitesEndpoint, bytes.NewReader(data))
			if err != nil {
				return
			}
			req.Header.Set("Authorization", "Bearer "+s.key)
			req.Header.Set("Content-Type", "application/json")
			res, err := s.client.Do(req)
			if err == nil {
				res.Body.Close()
				if res.StatusCode == http.StatusOK {
					log.Printf("AOF site sync complete, sites %d", len(origins))
					return
				}
				if res.StatusCode < 500 && res.StatusCode != 429 {
					log.Printf("AOF site sync rejected (HTTP %d)", res.StatusCode)
					return
				}
			}
			if ctx.Err() != nil {
				return
			}
			log.Print("AOF site sync unavailable, will retry")
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
			}
		}
	}()
	return func() { cancel(); <-done }
}
