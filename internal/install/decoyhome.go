package install

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
)

// decoyContent is random text shaped as the decoy's name suggests, of a length drawn for each file: a token line for
// a token or an API key, a cloud console's CSV, two lines of YAML, KEY=value lines for credentials and an env file,
// else a PEM private key.
// No two decoys need share a size or a shape.
func decoyContent(name string) []byte {
	switch {
	case strings.HasSuffix(name, ".csv"):
		return fmt.Appendf(nil, "Access key ID,Secret access key\n%s,%s\n", token(20+pick(13)), token(32+pick(33)))
	case strings.HasSuffix(name, ".yaml"):
		return fmt.Appendf(nil, "key: %s\nsecret: %s\n", token(24+pick(17)), token(32+pick(33)))
	case hasAnySuffix(name, "_token.old", "-api-key.bak"):
		return []byte(token(32+pick(33)) + "\n")
	case hasAnySuffix(name, "-credentials.bak", ".env.bak", ".env.old"):
		var b strings.Builder
		for _, k := range []string{"ACCESS_KEY", "SECRET", "TOKEN", "REFRESH"}[:2+pick(3)] {
			b.WriteString(k + "=" + token(20+pick(25)) + "\n")
		}
		return []byte(b.String())
	}
	return pemText(280 + pick(2120))
}

func hasAnySuffix(s string, suffixes ...string) bool {
	for _, x := range suffixes {
		if strings.HasSuffix(s, x) {
			return true
		}
	}
	return false
}

// token is n characters of URL-safe base64 from crypto/rand.
func token(n int) string {
	raw := make([]byte, n)
	_, _ = rand.Read(raw) // never fails: crypto/rand crashes the program instead
	return base64.RawURLEncoding.EncodeToString(raw)[:n]
}

// pemText is size random bytes in the shape of a PEM private key, never a real key.
func pemText(size int) []byte {
	raw := make([]byte, size)
	_, _ = rand.Read(raw) // never fails: crypto/rand crashes the program instead
	body := base64.StdEncoding.EncodeToString(raw)
	var lines strings.Builder
	for len(body) > 64 {
		lines.WriteString(body[:64] + "\n")
		body = body[64:]
	}
	return fmt.Appendf(nil, "-----BEGIN PRIVATE KEY-----\n%s%s\n-----END PRIVATE KEY-----\n", lines.String(), body)
}

var maintainerName = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
