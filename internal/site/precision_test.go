package site

import (
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func TestCanaryPolicy(t *testing.T) {
	a := NewProof("visit", 100)
	b := NewProof("visit", 100)
	if a.Record == b.Record || a.Token == b.Token || strings.Count(a.Token, ".") != 2 {
		t.Fatal("canaries must be independent")
	}
	if a.Present("visit", b.Token, 101) || a.Present("other", a.Token, 101) || a.Complete("visit", a.Token, a.Record, 101) {
		t.Fatal("unissued, copied or incomplete proof")
	}
	if !a.Present("visit", a.Token, 102) || a.Complete("visit", a.Token, a.Record, 103) {
		t.Fatal("need independent record")
	}
	a.Discover(104)
	if a.Complete("visit", b.Token, a.Record, 104) || a.Complete("visit", a.Token, b.Record, 104) || a.Complete("other", a.Token, a.Record, 104) {
		t.Fatal("mixed sessions")
	}
	if !a.Complete("visit", a.Token, a.Record, 161) || a.Complete("visit", a.Token, a.Record, 161) {
		t.Fatal("expected exactly one decision")
	}
	b.Discover(101)
	b.Present("visit", b.Token, 103)
	b.Discover(155)
	b.Present("visit", b.Token, 160)
	if b.Complete("visit", b.Token, b.Record, 161) || b.Present("visit", b.Token, 700) {
		t.Fatal("replay extended lifetime")
	}
}

func TestAttributionIsSeparate(t *testing.T) {
	var fingerprints = map[string]bool{}
	for _, ua := range []string{"", "Mozilla/5.0", "artex-enrich/1.0", "curl/8", "Cairn/1.0", "Strix/2", "PentAGI/1", "GPTBot/1.4"} {
		p := NewProof("visit", 10)
		p.Note("script", 11, ua)
		p.Note("archive", 12, ua)
		p.Note("preview", 13, ua)
		p.Note("preview", 14, ua)
		p.Note("export", 16, "curl/8")
		var e Event
		e.Decision(false, true, false)
		e.Behavior = p.Fingerprint()
		Attribute(&e, ua)
		if !e.Qualified || e.Score != 90 || !strings.HasPrefix(e.Behavior, "v1/S0L0T1X/") {
			t.Fatal("attribution changed decision")
		}
		if ua == "artex-enrich/1.0" && e.Claim != "artex" {
			t.Fatal("missing claim")
		}
		fingerprints[e.Behavior] = true
		raw, _ := json.Marshal(e)
		for _, data := range []string{p.Token, p.Record, "Mozilla/5.0", "artex-enrich/1.0"} {
			if strings.Contains(string(raw), data) {
				t.Fatal("private evidence leaked")
			}
		}
		var weak Event
		weak.Decision(true, false, false)
		Attribute(&weak, ua)
		if weak.Qualified || weak.Level != "review" {
			t.Fatal("tag or isolated token triggered alert")
		}
	}
	if len(fingerprints) < 3 {
		t.Fatal("missing client classes")
	}
}
func TestCrawlerHold(t *testing.T) {
	for _, raw := range []string{"157.55.39.1", "::ffff:157.55.39.1", "66.249.66.1"} {
		if !Crawler(netip.MustParseAddr(raw)) {
			t.Fatal("expected crawler entry", raw)
		}
	}
	for _, p := range crawlers {
		if !Crawler(p.Addr()) {
			t.Fatal("unmatched network")
		}
	}
	var e Event
	e.Decision(false, true, true)
	if e.Qualified || e.Escalated || e.Level != "review" {
		t.Fatal("excluded source qualified")
	}
}
