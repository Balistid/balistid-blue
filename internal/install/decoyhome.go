package install

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"syscall"
)

// The tags and the version of a POSIX ACL in its extended attribute (acl/include/acl_ea.h).
const (
	aclVersion  = 2
	aclUserObj  = 0x01
	aclUser     = 0x02
	aclGroupObj = 0x04
	aclGroup    = 0x08
	aclMask     = 0x10
	aclOther    = 0x20
	maxACLBytes = 4 << 10
)

// homeACL refuses a home whose access ACL holds an entry beyond owner, group and other, or which has a default ACL,
// and names each: setfacl -m recomputes the mask as the union of the group class, so an entry the mask held back
// would gain what it was held back from. Only what an earlier install left passes: the service's traverse entry and
// the mask that setfacl made with it.
func homeACL(cfg Config, abs string) error {
	def, err := xattr(abs, "system.posix_acl_default")
	if err != nil {
		return err
	}
	access, err := xattr(abs, "system.posix_acl_access")
	if err != nil {
		return err
	}
	var extra []string
	if def != nil {
		extra = append(extra, "a default ACL")
	}
	if access != nil {
		entries, err := aclEntries(access)
		if err != nil {
			return err
		}
		service, lerr := cfg.LookupUser(decoyGroup) // no such user before the first install's sysusers
		var groupObj, mask uint16
		hasMask, ours := false, false
		for _, e := range entries {
			switch e.tag {
			case aclUserObj, aclOther:
			case aclGroupObj:
				groupObj = e.perm
			case aclUser:
				if lerr == nil && int64(e.id) == int64(service) && e.perm == 1 {
					ours = true
					continue
				}
				extra = append(extra, fmt.Sprintf("user:%d:%s", e.id, rwx(e.perm)))
			case aclGroup:
				extra = append(extra, fmt.Sprintf("group:%d:%s", e.id, rwx(e.perm)))
			case aclMask:
				hasMask, mask = true, e.perm
			default:
				extra = append(extra, fmt.Sprintf("an entry of tag %#x", e.tag))
			}
		}
		if hasMask && (!ours || mask != groupObj|1) {
			extra = append(extra, "mask::"+rwx(mask))
		}
	}
	if len(extra) > 0 {
		return fmt.Errorf("the home's ACL holds more than owner, group and other: %s; remove it with setfacl first",
			strings.Join(extra, ", "))
	}
	return nil
}

type aclEntry struct {
	tag, perm uint16
	id        uint32
}

// xattr is the extended attribute name of the file at abs, or nil when it has none.
func xattr(abs, name string) ([]byte, error) {
	buf := make([]byte, maxACLBytes)
	n, err := syscall.Getxattr(abs, name, buf)
	switch {
	case errors.Is(err, syscall.ENODATA):
		return nil, nil
	case errors.Is(err, syscall.ERANGE):
		return nil, fmt.Errorf("the home's %s: over %d bytes", name, maxACLBytes)
	case err != nil:
		return nil, fmt.Errorf("the home's %s: %w", name, err)
	}
	return buf[:n], nil
}

// aclEntries decodes an ACL attribute: a little-endian version, then entries of tag, permissions and id.
func aclEntries(b []byte) ([]aclEntry, error) {
	if len(b) < 4 || (len(b)-4)%8 != 0 || binary.LittleEndian.Uint32(b) != aclVersion {
		return nil, errors.New("the home's ACL is not a version 2 POSIX ACL")
	}
	var out []aclEntry
	for b = b[4:]; len(b) > 0; b = b[8:] {
		out = append(out, aclEntry{binary.LittleEndian.Uint16(b), binary.LittleEndian.Uint16(b[2:]), binary.LittleEndian.Uint32(b[4:])})
	}
	return out, nil
}

func rwx(perm uint16) string {
	b := []byte("---")
	for i := range 3 {
		if perm&(4>>i) != 0 {
			b[i] = "rwx"[i]
		}
	}
	return string(b)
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
