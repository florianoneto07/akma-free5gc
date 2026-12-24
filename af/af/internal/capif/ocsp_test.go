package capif

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"golang.org/x/crypto/ocsp"
)

// good checks that der is a good OCSP response for cert, issued by issuer.
func good(der []byte, cert, issuer *x509.Certificate) error {
	if len(der) == 0 {
		return fmt.Errorf("no response")
	}
	r, err := ocsp.ParseResponseForCert(der, cert, issuer)
	if err != nil {
		return err
	}
	if r.Status != ocsp.Good {
		return fmt.Errorf("status %d", r.Status)
	}
	return nil
}

// TestInvokerStaples: the certificate of the API invoker goes with its OCSP
// response, of one fetch (TS 33.310 cl. 6.1b): from the server of the
// notifications, in TLS 1.2 (RFC 6066 cl. 8) and 1.3; to the CCF on CAPIF-1e
// and to the NEF on CAPIF-2e, in TLS 1.3 (RFC 8446 cl. 4.4.2.1).
func TestInvokerStaples(t *testing.T) {
	captureLockedLog(t)
	aef := newTestAEF(t)
	f := newFakeCCF(t)
	n := newTLSNEF(t, aef, f)
	cfg := f.settings(t, t.TempDir())
	cfg.APIScheme, cfg.AefCA = "https", aef.file
	cfg.NotificationDestination = "https://127.0.0.1/capif/notify"
	cfg.NotificationListen = "127.0.0.1:0"
	i, err := Start(context.Background(), cfg, "AKMA AF")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { i.Close(context.Background()) })
	invoker := i.stapler.Load().Certificate().Leaf
	if invoker == nil {
		t.Fatal("no certificate of the API invoker")
	}
	f.mu.Lock()
	requests, toCCF := f.ocspRequests[invoker.SerialNumber.Int64()], f.clientStaple
	f.mu.Unlock()
	if requests != 1 {
		t.Errorf("%d OCSP requests for the certificate of the API invoker", requests)
	}
	if err := good(toCCF, invoker, f.caCert); err != nil {
		t.Errorf("OCSP response to the CCF: %v", err)
	}
	n.mu.Lock()
	staples, versions := n.staples, n.versions
	n.mu.Unlock()
	if len(staples) != 1 || versions[0] != tls.VersionTLS13 {
		t.Fatalf("check-authentication at the NEF: %d, TLS %x", len(staples), versions)
	}
	if err := good(staples[0], invoker, f.caCert); err != nil {
		t.Errorf("OCSP response to the NEF: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(f.caCert)
	both := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	ccfCert := f.issue(t, "ccf", 3, both, "127.0.0.1")
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		conn, err := tls.Dial("tcp", i.NotificationAddr(), &tls.Config{
			RootCAs: pool, MaxVersion: version, Certificates: []tls.Certificate{ccfCert},
		})
		if err != nil {
			t.Fatalf("TLS %x: %v", version, err)
		}
		state := conn.ConnectionState()
		_ = conn.Close()
		if err := good(state.OCSPResponse, invoker, f.caCert); err != nil {
			t.Errorf("TLS %x: OCSP response of the server of the notifications: %v", version, err)
		}
	}
}

// TestServerResponse: the AF checks the OCSP response of the server on
// CAPIF-1e and on CAPIF-2e, and the one of the CCF as client of the
// notifications, in TLS 1.3 (TS 33.310 cl. 6.1b and 6.3.1; RFC 6960
// cl. 3.2): good dispenses the CRL, revoked refuses.
func TestServerResponse(t *testing.T) {
	logs := captureLockedLog(t)
	serial := big.NewInt(fakeServerSerial)

	// CAPIF-1e: good, with the certificate in the CRL: accepted.
	f := newFakeCCF(t)
	f.signCrl(fakeServerSerial)
	f.setServerStaple(ocspResponse(t, f.caCert, f.caKey, serial, false))
	i, err := Start(context.Background(), f.settings(t, t.TempDir()), "AKMA AF")
	if err != nil {
		t.Fatalf("CCF with a good response: %v", err)
	}
	i.Close(context.Background())
	if !strings.Contains(logs.String(), "TLS peer ccf: OCSP good") {
		t.Fatalf("no OCSP good in the log:\n%s", logs)
	}

	// Revoked, with a CRL without the certificate: refused.
	f = newFakeCCF(t)
	f.setServerStaple(ocspResponse(t, f.caCert, f.caKey, serial, true))
	if _, err = Start(context.Background(), f.settings(t, t.TempDir()), "AKMA AF"); err == nil ||
		!strings.Contains(err.Error(), "revoked by OCSP response") {
		t.Fatalf("CCF with a revoked response: %v", err)
	}
	if on, _, _ := f.counts(); on != 0 {
		t.Fatalf("onboarded %d", on)
	}

	// CAPIF-2e: the NEF with a revoked response: refused.
	aef := newTestAEF(t)
	f = newFakeCCF(t)
	n := newTLSNEF(t, aef, f)
	n.mu.Lock()
	n.staple = ocspResponse(t, aef.cert, aef.key, big.NewInt(2), true)
	n.mu.Unlock()
	cfg := f.settings(t, t.TempDir())
	cfg.APIScheme, cfg.AefCA = "https", aef.file
	if _, err = Start(context.Background(), cfg, "AKMA AF"); err == nil ||
		!strings.Contains(err.Error(), "check-authentication") || !strings.Contains(err.Error(), "revoked by OCSP response") {
		t.Fatalf("NEF with a revoked response: %v", err)
	}

	// The notifications: the client certificate of the CCF with its
	// response, in TLS 1.3.
	f = newFakeCCF(t)
	cfg = f.settings(t, t.TempDir())
	cfg.NotificationDestination = "https://127.0.0.1/capif/notify"
	cfg.NotificationListen = "127.0.0.1:0"
	if i, err = Start(context.Background(), cfg, "AKMA AF"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { i.Close(context.Background()) })
	uri := "https://" + i.NotificationAddr() + "/capif/notify"
	both := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	ccfCert := f.issue(t, "ccf", 3, both, "127.0.0.1")
	ccfCert.OCSPStaple = ocspResponse(t, f.caCert, f.caKey, big.NewInt(3), true)
	if _, _, err = notification(t, f.notifier(&ccfCert), "POST", uri, "application/json", "{}"); err == nil {
		t.Fatal("CCF with a revoked response: accepted")
	}
	ccfCert.OCSPStaple = ocspResponse(t, f.caCert, f.caKey, big.NewInt(3), false)
	if _, _, err = notification(t, f.notifier(&ccfCert), "POST", uri, "application/json", "{}"); err != nil {
		t.Fatalf("CCF with a good response: %v", err)
	}
	for _, s := range []string{"certificate 3 revoked by OCSP response", "TLS peer ccf: OCSP good"} {
		logs.wait(t, s)
	}
}
