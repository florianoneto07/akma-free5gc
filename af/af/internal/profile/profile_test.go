package profile

import (
	"bytes"
	"context"
	"crypto/tls"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/florianoneto07/akma-free5gc/af/af/internal/config"
	"github.com/florianoneto07/akma-free5gc/af/af/internal/logger"
	"github.com/florianoneto07/akma-free5gc/af/af/internal/server"
	"github.com/florianoneto07/akma-free5gc/af/akmatls"
	"github.com/florianoneto07/akma-free5gc/af/internal/pkitest"
)

// logBuffer takes the log of the AF, also from the goroutines of a server.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// startK2 starts the digest-tls profile p, and returns its address and the
// log of the start.
func startK2(t *testing.T, p config.Profile) (string, string, error) {
	t.Helper()
	logs := &logBuffer{}
	out := logger.Log.Out
	logger.Log.SetOutput(logs)
	defer logger.Log.SetOutput(out)
	p.Type, p.Listen = akmatls.ProfileDigestTLS, "127.0.0.1:0"
	c := config.Config{Configuration: config.Configuration{
		FQDN: fqdn, AanfList: testAanfList, Profiles: []config.Profile{p},
	}}
	s, err := c.Settings()
	if err != nil {
		t.Fatal(err)
	}
	r, err := Start(s.Profiles[0], s, server.New(s, &keys{}))
	if err != nil {
		return "", logs.String(), err
	}
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	return r.l.Addr().String(), logs.String(), nil
}

// TestDigestTLSResponse: the AF sends the OCSP response of its certificate in
// TLS 1.2 and in TLS 1.3, with the CA of the profile; without the CA, the
// responder or a response, it starts, warns and serves without one (TS 33.210
// cl. 6.2.2 and 6.2.3: "should").
func TestDigestTLSResponse(t *testing.T) {
	for _, c := range []struct {
		name    string
		setup   func(ca *pkitest.CA, p *config.Profile)
		stapled bool
		log     string
	}{
		{"with ca", nil, true, "OCSP response for " + fqdn + " (serial 2): good, next update "},
		{"without ca", func(_ *pkitest.CA, p *config.Profile) { p.CA = "" }, false,
			"no ca, the issuer of "},
		{"certificate without a responder", func(ca *pkitest.CA, p *config.Profile) {
			p.Certificate, p.Key, _ = ca.Files(ca.IssueWith(fqdn))
		}, false, "no OCSP responder in "},
		{"responder without an answer", func(ca *pkitest.CA, _ *config.Profile) { ca.StopOcsp() }, false,
			"status 503; serving without OCSP response"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ca := pkitest.New(t)
			var p config.Profile
			p.Certificate, p.Key, p.CA = ca.Files(ca.Issue(fqdn))
			if c.setup != nil {
				c.setup(ca, &p)
			}
			addr, logs, err := startK2(t, p)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Count(logs, c.log) != 1 || strings.Count(logs, "\n") != 1 {
				t.Errorf("log %q, want one line with %q", logs, c.log)
			}
			for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
				cfg := akmatls.ClientConfig(fqdn, ca.Pool)
				cfg.MaxVersion = version
				conn, err := tls.Dial("tcp", addr, cfg)
				if err != nil {
					t.Fatalf("%#04x: %v", version, err)
				}
				response := conn.ConnectionState().OCSPResponse
				_ = conn.Close()
				if (len(response) > 0) != c.stapled {
					t.Errorf("%#04x: %d octets of response, want one: %v", version, len(response), c.stapled)
				}
			}
		})
	}
}

// TestDigestTLSCaRefused: a ca that is not the issuer of the certificate
// stops the start.
func TestDigestTLSCaRefused(t *testing.T) {
	ca, other := pkitest.New(t), pkitest.New(t)
	var p config.Profile
	p.Certificate, p.Key, _ = ca.Files(ca.Issue(fqdn))
	notPem := filepath.Join(t.TempDir(), "not.pem")
	if err := os.WriteFile(notPem, []byte("not PEM"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, keyFile, otherFile := other.Files(other.Issue(fqdn))
	for file, want := range map[string]string{
		"none.pem": "none.pem", notPem: "no PEM certificate", keyFile: "no PEM certificate", otherFile: "did not issue",
	} {
		p.CA = file
		if _, _, err := startK2(t, p); err == nil || !strings.Contains(err.Error(), "digest-tls: ca: ") ||
			!strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", file, err, want)
		}
	}
}
