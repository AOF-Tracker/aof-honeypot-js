package site

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// Broad classes of attack input, for triage. The match itself is discarded.
// On its own a payload is ordinary scanner traffic and stays in local review.
// The patterns use the syntax that Go and JavaScript share.
//
//go:embed techniques.json
var techniqueList []byte

type technique struct {
	Name    string
	Headers bool     // also worth checking in header values
	Needs   []string // the pattern cannot match unless one of these is present
	Pattern string
	shape   *regexp.Regexp
}

var techniques = func() (list []technique) {
	if json.Unmarshal(techniqueList, &list) != nil || len(list) == 0 {
		panic("invalid technique list")
	}
	for i := range list {
		list[i].shape = regexp.MustCompile(list[i].Pattern)
	}
	return
}()

func (t technique) in(text string) bool {
	return slices.ContainsFunc(t.Needs, func(s string) bool { return strings.Contains(text, s) }) && t.shape.MatchString(text)
}

// Techniques classifies the input a client chose to send.
func Techniques(input, headers string) (found []string) {
	input, headers = strings.ToLower(Loose(Loose(input))), strings.ToLower(headers)
	for _, t := range techniques {
		if t.in(input) || t.Headers && t.in(headers) {
			found = append(found, t.Name)
		}
	}
	return
}

// Files and consoles that no page links to. Several distinct ones make a sweep.
var sensitive = regexp.MustCompile(`(?i)/\.(?:env|git|svn|hg|aws|ssh|docker|npmrc|htpasswd|htaccess|vscode|idea|ds_store)\b|wp-config|phpinfo|server-status|/actuator\b|/etc/passwd|\bid_[rd]sa\b|\.(?:sql|bak|old|pem|key|pfx|kdbx)$|/(?:backup|dump|database|db)[^/]*\.(?:zip|tar|t?gz|sql|7z|rar)$|/(?:config|settings|appsettings|credentials|secrets)[^/]*\.(?:json|ya?ml|php|ini|xml)$`)

func Sensitive(path string) bool { return len(path) <= 4096 && sensitive.MatchString(path) }

// Loose decodes percent and plus escapes and leaves malformed ones in place.
func Loose(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	nibble := func(c byte) int { return strings.IndexByte("0123456789abcdef", c|0x20) }
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '+' {
			c = ' '
		} else if c == '%' && i+2 < len(s) {
			if hi, lo := nibble(s[i+1]), nibble(s[i+2]); hi >= 0 && lo >= 0 {
				c = byte(hi<<4 | lo)
				i += 2
			}
		}
		out = append(out, c)
	}
	return string(out)
}
