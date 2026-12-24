package uaclient

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/florianoneto07/akma-free5gc/af/akmatls"
	"github.com/florianoneto07/akma-free5gc/af/internal/pkitest"
	"github.com/florianoneto07/akma-free5gc/shared/akma/afid"
	"github.com/florianoneto07/akma-free5gc/shared/akma/kdf"
)

// k2Lab is a UE and an AF of K.2, whose certificate and OCSP response the
// test chooses.
type k2Lab struct {
	ca    *pkitest.CA
	af    *fakeAF
	addr  string
	lines []string // the log of the client
	asked int      // K_AFs asked from the ME
}

func newK2Lab(t *testing.T, ca *pkitest.CA, cert tls.Certificate, response []byte) *k2Lab {
	t.Helper()
	cert.OCSPStaple = response
	cfg := akmatls.ServerConfig(nil)
	cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &cert, nil }
	l := &k2Lab{ca: ca, af: &fakeAF{info: honest(testKaf)}}
	l.addr = serveK2(t, l.af, cfg)
	return l
}

// session opens a session of the UE in the given TLS version, with the
// source address bind.
func (l *k2Lab) session(t *testing.T, version uint16, bind string) *Session {
	t.Helper()
	cfg := akmatls.ClientConfig("af1.akma.example", l.ca.Pool)
	cfg.MaxVersion, cfg.ClientSessionCache = version, tls.NewLRUClientSessionCache(1)
	s, err := NewSession(Config{
		FQDN: "af1.akma.example", Connect: l.addr, Path: "/ua/v1/session", TLS: cfg, Reconnect: true, LocalAddr: bind,
		Logf: func(format string, args ...any) { l.lines = append(l.lines, fmt.Sprintf(format, args...)) },
		Keys: func(context.Context, afid.UaStarID) (string, kdf.Key, error) {
			l.asked++
			return testAKid, testKaf, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// logged says whether a line of the log has all the texts.
func (l *k2Lab) logged(texts ...string) bool {
	return slices.ContainsFunc(l.lines, func(line string) bool {
		for _, text := range texts {
			if !strings.Contains(line, text) {
				return false
			}
		}
		return true
	})
}

var k2Versions = map[string]uint16{"TLS 1.2": tls.VersionTLS12, "TLS 1.3": tls.VersionTLS13}

// TestRevocation: after the chain and the name of the certificate of the AF,
// the UE checks its OCSP response and, without one that settles it, the CRL of
// its distribution point, by LDAP and then by HTTP; without the CRL, it
// refuses (TS 33.222 cl. 5.3.1.0; TS 33.310 cl. 6.1b and 6.3.1). An AF that is
// refused gets no request, and the ME is not asked for a K_AF.
func TestRevocation(t *testing.T) {
	const crl = "CRL of AKMA test CA fetched from "
	inAnHour := func() time.Time { return time.Now().Add(time.Hour) }
	for _, c := range []struct {
		name string
		// setup prepares the CA for the certificate and returns the response
		// of the AF, nil for none.
		setup   func(ca *pkitest.CA, cert tls.Certificate) []byte
		points  bool     // the certificate has a distribution point
		err     string   // "" when the AF is accepted
		fetches []string // the CRL fetches of the client
		log     []string // texts of one line of the log
	}{
		{"good response, without the CRL", func(ca *pkitest.CA, cert tls.Certificate) []byte {
			good := ca.Response(cert.Leaf.SerialNumber, inAnHour())
			ca.Revoke(cert) // only the CRL would refuse it
			return good
		}, true, "", nil, []string{"OCSP response of the AF: good, next update 20"}},
		{"revoked response", func(ca *pkitest.CA, cert tls.Certificate) []byte {
			ca.Revoke(cert)
			return ca.Response(cert.Leaf.SerialNumber, inAnHour())
		}, true, "revoked by OCSP response (at ", nil, []string{"OCSP response of the AF: revoked, next update 20"}},
		{"response of another certificate", func(ca *pkitest.CA, cert tls.Certificate) []byte {
			return ca.Response(ca.Issue("af1.akma.example").Leaf.SerialNumber, inAnHour())
		}, true, "", []string{"ldap 127.0.0.1"}, []string{"OCSP response invalid", "checking the CRL"}},
		{"no response, CRL by LDAP", nil, true, "", []string{"ldap 127.0.0.1"}, []string{crl + "ldap://"}},
		{"no response, revoked in the CRL by LDAP", func(ca *pkitest.CA, cert tls.Certificate) []byte {
			ca.Revoke(cert)
			return nil
		}, true, " revoked", []string{"ldap 127.0.0.1"}, []string{crl + "ldap://"}},
		{"no response, CRL by HTTP", func(ca *pkitest.CA, _ tls.Certificate) []byte {
			ca.StopLdap()
			return nil
		}, true, "", []string{"http 127.0.0.1"}, []string{crl + "http://"}},
		{"no response, revoked in the CRL by HTTP", func(ca *pkitest.CA, cert tls.Certificate) []byte {
			ca.StopLdap()
			ca.Revoke(cert)
			return nil
		}, true, " revoked", []string{"http 127.0.0.1"}, []string{"not fetched from ldap://", "; trying http://"}},
		{"no response, no CRL", func(ca *pkitest.CA, _ tls.Certificate) []byte {
			ca.StopLdap()
			ca.StopHttp()
			return nil
		}, true, "CRL of AKMA test CA not available: ldap://", nil, nil},
		{"good response, no distribution point", func(ca *pkitest.CA, cert tls.Certificate) []byte {
			return ca.Response(cert.Leaf.SerialNumber, inAnHour())
		}, false, "without a CRL distribution point", nil, nil},
	} {
		for name, version := range k2Versions {
			t.Run(c.name+", "+name, func(t *testing.T) {
				ca := pkitest.New(t)
				cert := ca.Issue("af1.akma.example")
				if !c.points {
					cert = ca.IssueWith("af1.akma.example")
				}
				var response []byte
				if c.setup != nil {
					response = c.setup(ca, cert)
				}
				l := newK2Lab(t, ca, cert, response)
				r, err := l.session(t, version, "").Establish(context.Background())
				if c.err == "" {
					if err != nil || r.TLSVersion != version {
						t.Errorf("%+v, %v", r, err)
					}
				} else if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Errorf("error %v, want %q", err, c.err)
				} else if l.asked != 0 || len(l.af.authzs) != 0 {
					t.Errorf("%d K_AFs asked, %d requests to an AF that was refused", l.asked, len(l.af.authzs))
				}
				if got := ca.Fetches(); !slices.Equal(got, c.fetches) {
					t.Errorf("CRL fetches %v, want %v", got, c.fetches)
				}
				if !l.logged(c.log...) && len(c.log) > 0 {
					t.Errorf("no %q in the log %q", c.log, l.lines)
				}
			})
		}
	}
}

// TestResumedSession: the response of the session is checked again in each
// resumed handshake, at the time of the moment; past its nextUpdate, the CRL
// decides (TS 33.222 cl. 5.3.1.5: a session is resumed for up to 24 hours).
func TestResumedSession(t *testing.T) {
	for name, version := range k2Versions {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ca := pkitest.New(t)
			cert := ca.Issue("af1.akma.example")
			// The times of a response have a tolerance of 5 minutes, which
			// ends in 3 s.
			end := time.Now().Add(3 * time.Second).Truncate(time.Second)
			l := newK2Lab(t, ca, cert, ca.Response(cert.Leaf.SerialNumber, end.Add(-5*time.Minute)))
			// In TLS 1.2 the AF refuses the ticket of a resumed connection
			// (akmatls.ServerConfig): every other connection is resumed, and
			// the next one here has to be.
			before := map[uint16]int{tls.VersionTLS12: 2, tls.VersionTLS13: 1}[version]
			open := func() *Session {
				s := l.session(t, version, "")
				for range before {
					if _, err := s.Establish(context.Background()); err != nil {
						t.Fatalf("within the tolerance: %v", err)
					}
				}
				return s
			}
			accepted, refused := open(), open()
			// Each session opens one connection more, for the challenge.
			if got := ca.Fetches(); len(got) != 0 || len(l.lines) != 2*(before+1) || !l.logged("OCSP response of the AF: good") {
				t.Fatalf("within the tolerance: CRL fetches %v, log %q", got, l.lines)
			}
			time.Sleep(time.Until(end) + 100*time.Millisecond)
			l.lines = nil
			if r, err := accepted.Establish(context.Background()); err != nil || !r.Resumed {
				t.Errorf("after the response, with the CRL: %+v, %v", r, err)
			}
			if !l.logged("OCSP response invalid (nextUpdate ", " passed); checking the CRL") ||
				!l.logged("CRL of AKMA test CA fetched from ldap://") {
				t.Errorf("after the response: log %q", l.lines)
			}
			ca.Revoke(cert)
			if _, err := refused.Establish(context.Background()); err == nil || !strings.Contains(err.Error(), " revoked") {
				t.Errorf("after the response, revoked in the CRL: %v", err)
			}
		})
	}
}

// TestCrlFromLocalAddr: the CRL is fetched from the source address of the
// session, the one of the PDU session, by LDAP and by HTTP.
func TestCrlFromLocalAddr(t *testing.T) {
	const pdu = "127.0.0.2"
	for _, by := range []string{"ldap", "http"} {
		ca := pkitest.New(t)
		if by == "http" {
			ca.StopLdap()
		}
		l := newK2Lab(t, ca, ca.Issue("af1.akma.example"), nil)
		if _, err := l.session(t, tls.VersionTLS13, pdu).Establish(context.Background()); err != nil {
			t.Fatalf("%s: %v", by, err)
		}
		if got := ca.Fetches(); !slices.Equal(got, []string{by + " " + pdu}) {
			t.Errorf("CRL fetches %v, want one by %s from %s", got, by, pdu)
		}
	}
}

// TestRevocationAfterOwnCheck: a check of the caller goes first, and the
// configuration of the caller does not change.
func TestRevocationAfterOwnCheck(t *testing.T) {
	ca := pkitest.New(t)
	refused := errors.New("refused by the caller")
	cfg := akmatls.ClientConfig("af1.akma.example", ca.Pool)
	calls := 0
	cfg.VerifyConnection = func(tls.ConnectionState) error { calls++; return refused }
	got := checkRevocation(cfg, &net.Dialer{}, nil)
	if err := got.VerifyConnection(tls.ConnectionState{}); !errors.Is(err, refused) || calls != 1 {
		t.Errorf("own check: %v, %d calls", err, calls)
	}
	cfg.VerifyConnection = nil
	if err := checkRevocation(cfg, &net.Dialer{}, nil).VerifyConnection(tls.ConnectionState{}); err == nil {
		t.Error("a connection without a verified chain accepted")
	}
	if cfg.VerifyConnection != nil {
		t.Error("the configuration of the caller changed")
	}
}
