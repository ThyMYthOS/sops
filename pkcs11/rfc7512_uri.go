package pkcs11

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/miekg/pkcs11"
)

// pkcs11URI wraps the PKCS#11 URI parsed according to RFC 7512 and its attributes.
// "raw" contains the original URI, "attrs" holds the key/value attributes.
type pkcs11URI struct {
	raw   string
	attrs map[string]string
}

// parsePKCS11URI parses a string in the form "pkcs11:..." into a `pkcs11URI`.
// Percent-encoded values are decoded; validation ensures correct components.
func parsePKCS11URI(raw string) (*pkcs11URI, error) {
	if raw == "" {
		return nil, errors.New("empty PKCS#11 URI")
	}
	if !strings.HasPrefix(raw, "pkcs11:") {
		return nil, fmt.Errorf("PKCS#11 URI must start with 'pkcs11:'")
	}
	rest := strings.TrimPrefix(raw, "pkcs11:")
	attrs := make(map[string]string)
	if rest != "" {
		for _, part := range strings.FieldsFunc(rest, func(r rune) bool { return r == ';' }) {
			kv := strings.SplitN(part, "=", 2)
			if len(kv) != 2 {
				return nil, fmt.Errorf("invalid PKCS#11 URI component %q", part)
			}
			key := strings.ToLower(kv[0])
			val, err := url.PathUnescape(kv[1])
			if err != nil {
				return nil, fmt.Errorf("invalid percent-encoding for %s: %w", key, err)
			}
			attrs[key] = val
		}
	}
	return &pkcs11URI{raw: raw, attrs: attrs}, nil
}

// attr returns the value of a URI attribute from `attrs` (case-insensitive keys).
func (u *pkcs11URI) attr(key string) string {
	return u.attrs[strings.ToLower(key)]
}

// idBytes converts the URI's `id` attribute into raw bytes.
// Supports percent-encoding (%XX) and pure hex strings; otherwise treats as ASCII.
func (u *pkcs11URI) idBytes() []byte {
	v := u.attr("id")
	if v == "" {
		return nil
	}
	if strings.Contains(v, "%") {
		var out []byte
		for i := 0; i < len(v); {
			if v[i] == '%' && i+2 < len(v) {
				hx := v[i+1 : i+3]
				b, err := hex.DecodeString(hx)
				if err != nil {
					return nil
				}
				out = append(out, b[0])
				i += 3
			} else {
				out = append(out, v[i])
				i++
			}
		}
		return out
	}
	if len(v)%2 == 0 {
		if bs, err := hex.DecodeString(v); err == nil {
			return bs
		}
	}
	return []byte(v)
}

// slotID returns the slot ID from the URI, if present.
// Return values: (slot, present?, error).
func (u *pkcs11URI) slotID() (uint, bool, error) {
	v := u.attr("slot-id")
	if v == "" {
		return 0, false, nil
	}
	parsed, err := strconv.ParseUint(v, 10, 32)
	if err != nil {
		return 0, false, fmt.Errorf("invalid slot-id in PKCS#11 URI: %w", err)
	}
	return uint(parsed), true, nil
}

// objectLabel returns the `object` attribute (object label) from the URI.
func (u *pkcs11URI) objectLabel() string {
	return u.attr("object")
}

// matchesSlot checks whether slot/token information matches the URI attributes.
// Optionally compares `slot-id`, `token`, `serial`, `model`, `manufacturer`.
func (u *pkcs11URI) matchesSlot(slot uint, tokenInfo pkcs11.TokenInfo) bool {
	if slotID, ok, _ := u.slotID(); ok && slotID != slot {
		return false
	}
	if token, ok := u.attrs["token"]; ok {
		if token != trimPaddedString(tokenInfo.Label) {
			return false
		}
	}
	if serial, ok := u.attrs["serial"]; ok {
		if serial != trimPaddedString(tokenInfo.SerialNumber) {
			return false
		}
	}
	if model, ok := u.attrs["model"]; ok {
		if model != trimPaddedString(tokenInfo.Model) {
			return false
		}
	}
	if mf, ok := u.attrs["manufacturer"]; ok {
		if mf != trimPaddedString(tokenInfo.ManufacturerID) {
			return false
		}
	}
	return true
}

// buildPKCS11URI builds a PKCS#11 URI from token metadata and object attributes.
func buildPKCS11URI(tokenLabel, serial string, objectLabel string, id []byte, typ string) string {
	token := url.PathEscape(tokenLabel)
	serialEsc := url.PathEscape(serial)
	object := url.PathEscape(objectLabel)
	var idEscaped string
	if len(id) > 0 {
		var b strings.Builder
		for _, by := range id {
			fmt.Fprintf(&b, "%%%02X", by)
		}
		idEscaped = b.String()
	}
	parts := []string{}
	if token != "" {
		parts = append(parts, fmt.Sprintf("token=%s", token))
	}
	if serialEsc != "" {
		parts = append(parts, fmt.Sprintf("serial=%s", serialEsc))
	}
	if object != "" {
		parts = append(parts, fmt.Sprintf("object=%s", object))
	}
	if idEscaped != "" {
		parts = append(parts, fmt.Sprintf("id=%s", idEscaped))
	}
	if typ != "" {
		parts = append(parts, fmt.Sprintf("type=%s", typ))
	}
	return "pkcs11:" + strings.Join(parts, ";")
}
