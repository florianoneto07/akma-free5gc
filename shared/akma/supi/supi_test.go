package supi

import (
	"errors"
	"strings"
	"testing"
)

func TestParseIMSI(t *testing.T) {
	s, err := Parse("imsi-208930000000001")
	if err != nil {
		t.Fatal(err)
	}
	if s.Type != IMSI || s.Param != "208930000000001" {
		t.Fatalf("Parse = %+v, want IMSI and the digits without prefix", s)
	}
	if s.SBI() != "imsi-208930000000001" {
		t.Fatalf("SBI() = %q", s.SBI())
	}
	if _, ok := s.Param.Realm(); ok {
		t.Fatal("an IMSI has no realm")
	}
}

// TestParseNAITypes checks the three SUPI types in NAI format: P0 is the NAI
// (TS 33.501 A.7.0), and the realm is the Home Network Identifier
// (TS 23.003 cl. 2.2B).
func TestParseNAITypes(t *testing.T) {
	for _, c := range []struct {
		sbi   string
		typ   Type
		param string
		realm string
	}{
		{"nai-akma-user-0001@operator.com", NSI, "akma-user-0001@operator.com", "operator.com"},
		// TS 23.003 cl. 28.15.2, EXAMPLE 1.
		{"gci-00-00-5E-00-53-00@5gc.mnc012.mcc345.3gppnetwork.org", GCI,
			"00-00-5E-00-53-00@5gc.mnc012.mcc345.3gppnetwork.org", "5gc.mnc012.mcc345.3gppnetwork.org"},
		// A GLI is up to 200 base64 characters (TS 23.003 cl. 28.16.4).
		{"gli-bGluZS0wMDAx@operator.com", GLI, "bGluZS0wMDAx@operator.com", "operator.com"},
	} {
		s, err := Parse(c.sbi)
		if err != nil {
			t.Fatalf("Parse(%q): %v", c.sbi, err)
		}
		if s.Type != c.typ || string(s.Param) != c.param {
			t.Errorf("Parse(%q) = %+v", c.sbi, s)
		}
		if s.SBI() != c.sbi {
			t.Errorf("SBI() = %q, want %q", s.SBI(), c.sbi)
		}
		if realm, ok := s.Param.Realm(); !ok || realm != c.realm {
			t.Errorf("Realm() of %q = %q, %v", c.sbi, realm, ok)
		}
		if p, err := FromSBI(c.sbi); err != nil || p != s.Param {
			t.Errorf("FromSBI(%q) = %q, %v", c.sbi, p, err)
		}
	}
}

// TestNFKC checks that the NAI is put in NFKC (TS 33.220 B.2.1.2).
func TestNFKC(t *testing.T) {
	p, err := FromSBI("nai-ａｋｍａ-user-0001@operator.com")
	if err != nil {
		t.Fatal(err)
	}
	if p != "akma-user-0001@operator.com" {
		t.Fatalf("Param = %q", p)
	}
	if err := Param("ａｋｍａ@operator.com").Validate(); !errors.Is(err, ErrMalformed) {
		t.Fatalf("a parameter outside NFKC: err = %v", err)
	}
}

func TestMalformed(t *testing.T) {
	for _, s := range []string{
		"",
		"208930000000001",       // no SBI prefix
		"imsi-1234",             // fewer than 5 digits
		"imsi-1234567890123456", // more than 15 digits
		"imsi-20893000000000a",
		"imsi-user@operator.com",
		"IMSI-208930000000001",
		"suci-0-208-93-0000-0-0-0000000001", // a SUCI, not a SUPI
		"foo-user@operator.com",             // no KDF parameter for another type
		"nai-",
		"nai-12345",
		"nai-user",
		"nai-@operator.com",
		"nai-user@",
		"nai-user@com", // a realm has two labels at least (RFC 7542 cl. 2.2)
		"nai-us..er@operator.com",
		"nai-.user@operator.com",
		"nai-user@op..com",
		"nai-user@-op.com",
		"nai-user@op-.com",
		"nai-a@b@operator.com",
		"gci-x y@operator.com",
		"gli-x@oper_ator.com",
		"nai-\xff@operator.com",
	} {
		if _, err := FromSBI(s); !errors.Is(err, ErrMalformed) {
			t.Errorf("FromSBI(%q): err = %v, want ErrMalformed", s, err)
		}
	}
}

// TestPrefixRejectedAtKDFLayer checks that a parameter still carrying the
// "imsi-" prefix is refused: P0 is the IMSI of TS 23.003 cl. 2.2, digits only
// (TS 33.501 A.7.0). The "nai-" prefix is part of a valid NAI and cannot be
// refused there.
func TestPrefixRejectedAtKDFLayer(t *testing.T) {
	if err := Param("imsi-208930000000001").Validate(); !errors.Is(err, ErrMalformed) {
		t.Fatalf("Validate: err = %v, want ErrMalformed", err)
	}
	if err := Param("nai-akma-user-0001@operator.com").Validate(); err != nil {
		t.Fatalf("Validate of an NAI that starts with nai-: %v", err)
	}
}

// TestErrorsDoNotLeakSUPI checks that error messages never carry the SUPI.
func TestErrorsDoNotLeakSUPI(t *testing.T) {
	for _, s := range []string{"imsi-2089300000000a1", "nai-akma user@operator.com"} {
		_, err := FromSBI(s)
		if err == nil || strings.Contains(err.Error(), "20893") || strings.Contains(err.Error(), "akma") {
			t.Fatalf("error = %v", err)
		}
	}
}
