// Package supi converts the SBI representation of a SUPI (TS 29.571 type
// Supi) into the KDF input parameter of TS 33.501 Annex A.7.0, which
// TS 33.535 A.2 and A.3 use for K_AKMA and A-TID.
package supi

import (
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// ErrMalformed reports a value that is not a valid SUPI of a known type.
// Error messages never include the SUPI itself.
var ErrMalformed = errors.New("supi: malformed SUPI")

// Type is the SUPI type (TS 23.003 cl. 2.2A).
type Type int

const (
	// IMSI is an IMSI-type SUPI (TS 23.003 cl. 2.1).
	IMSI Type = iota
	// NSI is a network specific identifier, an NAI (TS 23.003 cl. 28.7.2).
	NSI
	// GCI is a Global Cable Identifier in NAI format (TS 23.003 cl. 28.15.2).
	GCI
	// GLI is a Global Line Identifier in NAI format (TS 23.003 cl. 28.16.2).
	GLI
)

// prefixes are those of the TS 29.571 Supi pattern
// "^(imsi-[0-9]{5,15}|nai-.+|gci-.+|gli-.+|.+)$".
var prefixes = map[Type]string{IMSI: "imsi-", NSI: "nai-", GCI: "gci-", GLI: "gli-"}

// imsiDigits follows the IMSI part of the TS 29.571 Supi pattern "imsi-[0-9]{5,15}".
var imsiDigits = regexp.MustCompile(`^[0-9]{5,15}$`)

// Param is the SUPI as KDF input parameter, P0 of TS 33.501 A.7.0: for an
// IMSI-type SUPI, the IMSI as defined in TS 23.003 clause 2.2, the decimal
// digits without the "imsi-" prefix of the SBI representation; for the other
// types, the NAI "username@realm" (TS 23.003 cl. 28.7.2, 28.15.2, 28.16.2),
// represented as a character string as in TS 33.220 B.2.1.2, that is in
// NFKC.
type Param string

// SUPI is a SUPI read from its SBI representation.
type SUPI struct {
	Type  Type
	Param Param
}

// Parse reads an SBI SUPI: "imsi-<digits>", or "nai-", "gci-" or "gli-"
// followed by an NAI (TS 29.571). The NAI is normalized with NFKC
// (TS 33.220 B.2.1.2). Any other form is ErrMalformed: the KDF parameter of
// another type is not defined (TS 33.501 A.7.0).
func Parse(sbi string) (SUPI, error) {
	for t, prefix := range prefixes {
		v, ok := strings.CutPrefix(sbi, prefix)
		if !ok {
			continue
		}
		if t != IMSI {
			v = norm.NFKC.String(v)
		}
		p := Param(v)
		if (t == IMSI) != p.IsIMSI() || p.Validate() != nil {
			return SUPI{}, ErrMalformed
		}
		return SUPI{Type: t, Param: p}, nil
	}
	return SUPI{}, ErrMalformed
}

// FromSBI converts an SBI SUPI into the KDF parameter.
func FromSBI(sbi string) (Param, error) {
	s, err := Parse(sbi)
	return s.Param, err
}

// SBI returns the SBI representation of s (TS 29.571).
func (s SUPI) SBI() string {
	return prefixes[s.Type] + string(s.Param)
}

// IsIMSI reports whether p has the form of the KDF parameter of an
// IMSI-type SUPI: decimal digits only.
func (p Param) IsIMSI() bool {
	return imsiDigits.MatchString(string(p))
}

// Validate reports whether p is a well-formed KDF parameter: the digits of
// an IMSI, or an NAI in NFKC. A value that still carries the "imsi-" prefix
// is rejected. One with the "nai-", "gci-" or "gli-" prefix cannot be told
// from an NAI whose username starts that way.
func (p Param) Validate() error {
	if p.IsIMSI() {
		return nil
	}
	s := string(p)
	if !norm.NFKC.IsNormalString(s) {
		return ErrMalformed
	}
	user, realm, ok := strings.Cut(s, "@")
	if !ok || !validUsername(user) || !validRealm(realm) {
		return ErrMalformed
	}
	return nil
}

// Realm returns the realm of an NAI parameter: the Home Network Identifier of
// a SUPI of type NSI, GLI or GCI is a domain name, the realm part of its NAI
// (TS 23.003 cl. 2.2B). It reports false for an IMSI or an invalid parameter.
func (p Param) Realm() (string, bool) {
	if p.IsIMSI() || p.Validate() != nil {
		return "", false
	}
	_, realm, _ := strings.Cut(string(p), "@")
	return realm, true
}

// validUsername follows utf8-username of RFC 7542 cl. 2.2: strings of
// utf8-atext separated by single dots.
func validUsername(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if part == "" {
			return false
		}
		for _, r := range part {
			if !atext(r) {
				return false
			}
		}
	}
	return true
}

// validRealm follows utf8-realm of RFC 7542 cl. 2.2: at least two labels,
// each of utf8-rtext with inner hyphens.
func validRealm(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || strings.HasPrefix(l, "-") || strings.HasSuffix(l, "-") {
			return false
		}
		for _, r := range l {
			if r != '-' && !rtext(r) {
				return false
			}
		}
	}
	return true
}

// rtext is utf8-rtext of RFC 7542: ALPHA, DIGIT or a non-ASCII character.
func rtext(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r >= utf8.RuneSelf
}

// atext is utf8-atext of RFC 7542.
func atext(r rune) bool {
	return rtext(r) || strings.ContainsRune("!#$%&'*+-/=?^_`{|}~", r)
}
