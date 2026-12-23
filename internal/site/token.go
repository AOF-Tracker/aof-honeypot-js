package site

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

// NewToken returns a random canary with a JWT-shaped envelope, and the
// identifier inside it. It is never signed with an application key.
func NewToken(expires int64) (token, id string) {
	enc := base64.RawURLEncoding.EncodeToString
	b := make([]byte, 52)
	rand.Read(b)
	id = hex.EncodeToString(b[:20])
	claims := fmt.Sprintf(`{"aud":"catalog-preview","scope":"read:public","jti":"%s","exp":%d}`, id, expires)
	return enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(claims)) + "." + enc(b[20:]), id
}

func open(token string) (head, claims map[string]any) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return nil, nil
	}
	for i, out := range []*map[string]any{&head, &claims} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil || json.Unmarshal(raw, out) != nil {
			return nil, nil
		}
	}
	return
}

// TokenID reads the identifier a client claims. An edited token normally keeps
// the one it was issued with. The caller must look it up.
func TokenID(token string) string {
	_, claims := open(token)
	id, _ := claims["jti"].(string)
	return id
}

// Rewritten reports whether the header or the claims differ from the issued
// token. A damaged signature alone is a copying mistake, not a forgery.
func Rewritten(issued, submitted string) bool {
	head, claims := open(issued)
	h, c := open(submitted)
	return h["alg"] != head["alg"] || !reflect.DeepEqual(c, claims)
}

// PreviewScript has no call site. It exists only inside a decoy asset.
func PreviewScript(token, path string) string {
	return fmt.Sprintf("\n(()=>{const t=%q;function preview(){return fetch(%q,{method:\"POST\",credentials:\"omit\",headers:{\"X-Catalog-Token\":t}})}})();", token, path)
}

func Preview(next string) map[string]string {
	return map[string]string{"scope": "public", "export": next, "method": "POST", "access": "operator-only", "tokenHeader": "X-Catalog-Token", "recordHeader": "X-Record-ID"}
}
