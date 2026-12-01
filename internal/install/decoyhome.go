package install

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"
)

// homeACL refuses a home whose ACL setfacl -m could widen, naming the attribute: -m recomputes the mask as the union
// of the group class, so an entry the mask holds back would gain what it was held back from. A home without an ACL
// passes, and so does exactly what an earlier install leaves on a home of group ---: owner, the service's --x entry,
// group ---, a mask of --x and other. The attribute is compared whole, never decoded.
func homeACL(cfg Config, abs string) error {
	fi, err := os.Lstat(abs)
	if err != nil {
		return fmt.Errorf("the home: %w", err)
	}
	for _, name := range []string{"system.posix_acl_default", "system.posix_acl_access"} {
		buf := make([]byte, 256)
		n, err := syscall.Getxattr(abs, name, buf)
		switch {
		case errors.Is(err, syscall.ENODATA):
			continue
		case err != nil && !errors.Is(err, syscall.ERANGE):
			return fmt.Errorf("the home's %s: %w", name, err)
		case err == nil && name == "system.posix_acl_access" && bytes.Equal(buf[:n], earlierACL(cfg, fi.Mode())):
			continue
		}
		return fmt.Errorf("the home has %s beyond what an earlier install leaves: remove it with setfacl first", name)
	}
	return nil
}

// earlierACL is the access ACL an earlier install leaves on a home of mode, or nil before the service's user exists.
func earlierACL(cfg Config, mode fs.FileMode) []byte {
	uid, err := cfg.LookupUser(decoyGroup)
	if err != nil {
		return nil
	}
	const undef = 0xffffffff
	b := binary.LittleEndian.AppendUint32(nil, 2)                                                               // version 2, then tag, permissions and id per entry
	for _, e := range [][3]uint32{{0x01, uint32(mode>>6) & 7, undef}, {0x02, 1, uint32(uid)}, {0x04, 0, undef}, //nolint:gosec // a passwd uid
		{0x10, 1, undef}, {0x20, uint32(mode) & 7, undef}} {
		b = binary.LittleEndian.AppendUint16(b, uint16(e[0])) //nolint:gosec // a tag
		b = binary.LittleEndian.AppendUint16(b, uint16(e[1])) //nolint:gosec // permissions
		b = binary.LittleEndian.AppendUint32(b, e[2])
	}
	return b
}

// decoyContent is random text shaped as the decoy's name suggests, of a length drawn for each file: a token line for
// a token, key or secret, small JSON for JSON, KEY=value lines for credentials and an env file, else a PEM private key.
// No two decoys need share a size or a shape.
func decoyContent(name string) []byte {
	switch {
	case strings.HasSuffix(name, ".json"):
		return fmt.Appendf(nil, "{\n  \"key\": \"%s\",\n  \"secret\": \"%s\"\n}\n", token(24+pick(17)), token(32+pick(33)))
	case hasAnySuffix(name, "_token", "-token.txt", "-api-key", "_secret.txt"):
		return []byte(token(32+pick(33)) + "\n")
	case hasAnySuffix(name, "-credentials", ".env.bak"):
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
