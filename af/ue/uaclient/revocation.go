package uaclient

import (
	"crypto/tls"
	"net"
	"time"

	"github.com/free5gc/openapi/sbitls"
)

// checkRevocation returns cfg with the check of the revocation of the
// certificate of the AF, after its chain and its name (TS 33.222 cl. 5.3.1.0;
// TS 33.310 cl. 6.1b and 6.3.1): the OCSP response that the AF sends in the
// handshake, by the rules of RFC 6960 cl. 3.2; without a response that settles
// it, the CRL of the distribution point of the certificate; without the CRL,
// refused. The CRL is fetched with dialer, as the connections to the AF: from
// the address of the PDU session, through the user plane.
//
// crypto/tls keeps the response in the session and calls VerifyConnection in
// the resumed handshakes too: a response past its nextUpdate goes to the CRL.
func checkRevocation(cfg *tls.Config, dialer *net.Dialer, logf logFunc) *tls.Config {
	checker := sbitls.NewCrlCheckerWith(logf, sbitls.CrlCheckerOptions{
		Dial: dialer.DialContext,
		Response: func(status string, nextUpdate time.Time) {
			logf.Infof("OCSP response of the AF: %s, next update %s", status, nextUpdate.UTC().Format(time.RFC3339))
		},
	})
	cfg = cfg.Clone()
	before := cfg.VerifyConnection
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if before != nil {
			if err := before(state); err != nil {
				return err
			}
		}
		return checker.VerifyServer(state)
	}
	return cfg
}

// logFunc is Config.Logf as the log of package sbitls.
type logFunc func(format string, args ...any)

func (f logFunc) Infof(format string, args ...any) {
	if f != nil {
		f(format, args...)
	}
}

func (f logFunc) Warnf(format string, args ...any) { f.Infof(format, args...) }
