package capif

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/florianoneto07/akma-free5gc/af/af/internal/aanf"
	"github.com/florianoneto07/akma-free5gc/af/af/internal/logger"
	"github.com/florianoneto07/akma-free5gc/af/af/internal/nef"
	"github.com/florianoneto07/akma-free5gc/shared/akma/afid"
	"github.com/free5gc/openapi/models"
)

// lockedBuffer is a log output that the server of the notifications writes
// while the test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// wait waits for s in the log: the server writes the line of a refused handshake
// after the alert, when the client may already have its error.
func (b *lockedBuffer) wait(t *testing.T, s string) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !strings.Contains(b.String(), s); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("no %q in the log:\n%s", s, b)
		}
	}
}

func captureLockedLog(t *testing.T) *lockedBuffer {
	t.Helper()
	var buf lockedBuffer
	out := logger.Log.Out
	logger.Log.SetOutput(&buf)
	t.Cleanup(func() { logger.Log.SetOutput(out) })
	return &buf
}

// notifier is a client of the server of the notifications of the AF over
// HTTP/1.1, as the CCF (TS 29.222 cl. 7.6): it checks the certificate of the
// API invoker with the CA of the CCF and the host of the URI.
func (f *fakeCCF) notifier(cert *tls.Certificate) *http.Client {
	pool := x509.NewCertPool()
	pool.AddCert(f.caCert)
	tc := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if cert != nil {
		tc.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}
}

// notification sends a request to the server of the notifications; it
// returns the status and the ProblemDetails of the answer.
func notification(t *testing.T, c *http.Client, method, uri, contentType, body string) (int,
	models.ProblemDetails, error) {
	t.Helper()
	req, err := http.NewRequest(method, uri, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	rsp, err := c.Do(req)
	if err != nil {
		return 0, models.ProblemDetails{}, err
	}
	defer rsp.Body.Close()
	var pd models.ProblemDetails
	if rsp.Header.Get("Content-Type") == "application/problem+json" {
		_ = json.NewDecoder(rsp.Body).Decode(&pd)
	}
	return rsp.StatusCode, pd, nil
}

func securityNotification(t *testing.T, n models.CapifSecurityNotification) string {
	t.Helper()
	b, err := json.Marshal(n)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestNotifications covers the server of the notifications of the CAPIF
// core function (TS 29.222 cl. 8.5.3.2): mutual TLS, with the certificate of
// the API invoker and a client certificate of the CCF; the revocation of the
// authorization (cl. 5.6.2.5.2): the access token discarded and, for the
// AKMA API, K_AF refused as when the NEF does not answer.
func TestNotifications(t *testing.T) {
	logs := captureLockedLog(t)
	f := newFakeCCF(t)
	// Before the start: the CRL that the AF downloads.
	const revokedSerial = 4
	f.signCrl(revokedSerial)
	cfg := f.settings(t, t.TempDir())
	cfg.NotificationDestination = "https://127.0.0.1/capif/notify"
	cfg.NotificationListen = "127.0.0.1:0"
	i, err := Start(context.Background(), cfg, "AKMA AF")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { i.Close(context.Background()) })
	addr := i.NotificationAddr()
	if addr == "" || !strings.Contains(logs.String(), "CCF notifications served at "+addr) {
		t.Fatalf("address %q, log:\n%s", addr, logs)
	}
	uri := "https://" + addr + "/capif/notify"
	if tok := tokenOf(t, i); tok != "token-1" {
		t.Fatalf("token %q", tok)
	}

	both := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}
	ccfCert := f.issue(t, "ccf", 3, both, "127.0.0.1")
	ccf := f.notifier(&ccfCert)
	revoked := map[string]string{"apiInvokerId": "invoker-1", "aefId": "nef-aef"}
	body := securityNotification(t, models.CapifSecurityNotification{ApiInvokerId: "invoker-1", AefId: "nef-aef",
		ApiIds: []string{"api-1"}, Cause: models.CapifCause_OVERLIMIT_USAGE})

	// The TLS: a client certificate of the CA of the CCF, not revoked.
	otherKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	otherDER, _ := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "ccf"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: both, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "other CA"}},
		&otherKey.PublicKey, otherKey)
	revokedCert := f.issue(t, "ccf", revokedSerial, both, "127.0.0.1")
	for name, c := range map[string]*http.Client{
		"no client certificate": f.notifier(nil),
		"another CA":            f.notifier(&tls.Certificate{Certificate: [][]byte{otherDER}, PrivateKey: otherKey}),
		"revoked":               f.notifier(&revokedCert),
	} {
		if status, _, err := notification(t, c, http.MethodPost, uri, "application/json", body); err == nil {
			t.Fatalf("%s: answered %d", name, status)
		}
	}
	logs.wait(t, "CCF notifications: http: TLS handshake error")

	// The certificate of another API invoker, of the same CA: not the CCF.
	invokerCert := f.issue(t, "invoker-9", 5, both, "192.0.2.10")
	status, pd, err := notification(t, f.notifier(&invokerCert), http.MethodPost, uri, "application/json", body)
	if err != nil || status != http.StatusForbidden {
		t.Fatalf("another API invoker: %d %v", status, err)
	}
	if !strings.Contains(logs.String(), "CCF notification refused: 403 , not the CCF (certificate of invoker-9)") {
		t.Fatalf("no refusal in the log:\n%s", logs)
	}

	// The path, the method and the body.
	for _, c := range []struct {
		name, method, uri, contentType, body string
		status                               int
		cause, param                         string
	}{
		{"another path", http.MethodPost, "https://" + addr + "/other", "application/json", body, 404, "", ""},
		{"GET", http.MethodGet, uri, "", "", 405, "", ""},
		{"not JSON", http.MethodPost, uri, "text/plain", body, 415, "", ""},
		{"malformed", http.MethodPost, uri, "application/json", "{", 400, "", ""},
		{"no apiInvokerId", http.MethodPost, uri, "application/json",
			`{"apiIds":["api-1"],"cause":"OVERLIMIT_USAGE"}`, 400, "MANDATORY_IE_MISSING", "/apiInvokerId"},
		{"another API invoker", http.MethodPost, uri, "application/json",
			`{"apiInvokerId":"invoker-9","apiIds":["api-1"],"cause":"OVERLIMIT_USAGE"}`, 400,
			"MANDATORY_IE_INCORRECT", "/apiInvokerId"},
		{"no apiIds", http.MethodPost, uri, "application/json",
			`{"apiInvokerId":"invoker-1","cause":"OVERLIMIT_USAGE"}`, 400, "MANDATORY_IE_MISSING", "/apiIds"},
		{"an empty apiId", http.MethodPost, uri, "application/json",
			`{"apiInvokerId":"invoker-1","apiIds":["api-1",""],"cause":"OVERLIMIT_USAGE"}`, 400,
			"MANDATORY_IE_INCORRECT", "/apiIds/1"},
		{"no cause", http.MethodPost, uri, "application/json",
			`{"apiInvokerId":"invoker-1","apiIds":["api-1"]}`, 400, "MANDATORY_IE_MISSING", "/cause"},
	} {
		status, pd, err := notification(t, ccf, c.method, c.uri, c.contentType, c.body)
		param := ""
		if len(pd.InvalidParams) > 0 {
			param = pd.InvalidParams[0].Param
		}
		if err != nil || status != c.status || pd.Cause != c.cause || param != c.param {
			t.Fatalf("%s: %d %+v %v", c.name, status, pd, err)
		}
	}
	if tok := tokenOf(t, i); tok != "token-1" {
		t.Fatalf("token after the refused notifications: %q", tok)
	}

	// Another service API, or the AKMA API at another AEF: the access token
	// discarded, and a new one.
	for k, n := range []models.CapifSecurityNotification{
		{ApiInvokerId: revoked["apiInvokerId"], AefId: revoked["aefId"], ApiIds: []string{"api-other"},
			Cause: models.CapifCause_UNEXPECTED_REASON},
		{ApiInvokerId: revoked["apiInvokerId"], AefId: "other-aef", ApiIds: []string{"api-1"},
			Cause: models.CapifCause_UNEXPECTED_REASON},
	} {
		status, pd, err := notification(t, ccf, http.MethodPost, uri, "application/json; charset=utf-8",
			securityNotification(t, n))
		if err != nil || status != http.StatusNoContent {
			t.Fatalf("notification %d: %d %+v %v", k, status, pd, err)
		}
		if want := "token-" + string(rune('2'+k)); tokenOf(t, i) != want {
			t.Fatalf("notification %d: token %q, want %q", k, tokenOf(t, i), want)
		}
	}
	if !strings.Contains(logs.String(), "Authorization of API invoker invoker-1 revoked by the CCF for api-other "+
		"(UNEXPECTED_REASON): access token discarded") {
		t.Fatalf("no revocation in the log:\n%s", logs)
	}

	// The AKMA API at the AEF in use: no token any more, and K_AF refused
	// as when the NEF does not answer.
	status, pd, err = notification(t, ccf, http.MethodPost, uri, "application/json", body)
	if err != nil || status != http.StatusNoContent {
		t.Fatalf("revocation: %d %+v %v", status, pd, err)
	}
	if !strings.Contains(logs.String(), "Authorization of API invoker invoker-1 revoked by the CCF for api-1 "+
		"(OVERLIMIT_USAGE): access token discarded") {
		t.Fatalf("no revocation in the log:\n%s", logs)
	}
	if _, err := i.TokenCtx(context.Background(), "", ""); err == nil ||
		!strings.Contains(err.Error(), "revoked (OVERLIMIT_USAGE)") {
		t.Fatalf("token after the revocation: %v", err)
	}
	id, err := afid.New("af1.akma.example", afid.UaStarID{1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nef.New(i.APIRoot(), false, i).ApplicationKey(context.Background(), id, "a-kid"); !errors.Is(err,
		aanf.ErrUnavailable) || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("K_AF after the revocation: %v", err)
	}
	if _, _, tokens := f.counts(); tokens != 3 {
		t.Fatalf("tokens requested: %d", tokens)
	}
	for _, s := range []string{"token-1", "token-2", "token-3", "secret-1", "PRIVATE KEY"} {
		if strings.Contains(logs.String(), s) {
			t.Fatalf("%q in the log", s)
		}
	}

	// Close stops the server.
	i.Close(context.Background())
	if c, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		c.Close()
		t.Fatal("server of the notifications open after Close")
	}
}

// TestNotificationsAfterOnboardingAgain: after a new onboarding, the server
// of the notifications has the new certificate, for the new API invoker.
func TestNotificationsAfterOnboardingAgain(t *testing.T) {
	captureLockedLog(t)
	f := newFakeCCF(t)
	cfg := f.settings(t, t.TempDir())
	cfg.NotificationDestination = "https://127.0.0.1/capif/notify"
	cfg.NotificationListen = "127.0.0.1:0"
	i, err := Start(context.Background(), cfg, "AKMA AF")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { i.Close(context.Background()) })
	f.restart()
	tokenOf(t, i)
	if i.ID() != "invoker-2" {
		t.Fatalf("invoker %q", i.ID())
	}
	pool := x509.NewCertPool()
	pool.AddCert(f.caCert)
	ccfCert := f.issue(t, "ccf", 3, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, "127.0.0.1")
	conn, err := tls.Dial("tcp", i.NotificationAddr(), &tls.Config{RootCAs: pool, ServerName: "127.0.0.1",
		Certificates: []tls.Certificate{ccfCert}})
	if err != nil {
		t.Fatal(err)
	}
	if cn := conn.ConnectionState().PeerCertificates[0].Subject.CommonName; cn != "invoker-2" {
		t.Fatalf("certificate of %s", cn)
	}
	conn.Close()
	uri := "https://" + i.NotificationAddr() + "/capif/notify"
	for id, want := range map[string]int{"invoker-1": http.StatusBadRequest, "invoker-2": http.StatusNoContent} {
		status, pd, err := notification(t, f.notifier(&ccfCert), http.MethodPost, uri, "application/json",
			securityNotification(t, models.CapifSecurityNotification{ApiInvokerId: id, AefId: "nef-aef",
				ApiIds: []string{"api-1"}, Cause: models.CapifCause_UNEXPECTED_REASON}))
		if err != nil || status != want {
			t.Fatalf("%s: %d %+v %v", id, status, pd, err)
		}
	}
}

// TestStateForTheNotifications: at the start, a state whose certificate
// does not serve the notifications at notificationDestination is set aside,
// and the AF onboards again (TS 33.310 cl. 6.1.3a).
func TestStateForTheNotifications(t *testing.T) {
	logs := captureLog(t)
	f := newFakeCCF(t)
	cfg := f.settings(t, t.TempDir())

	// A certificate of the onboarding for clients only: refused.
	f.setNoServerAuth(true)
	if _, err := Start(context.Background(), cfg, "AKMA AF"); err == nil ||
		!strings.Contains(err.Error(), "has no serverAuth") {
		t.Fatalf("certificate without serverAuth: %v", err)
	}
	if st, _ := loadState(cfg.State); st != nil {
		t.Fatalf("state saved: %+v", st)
	}
	f.setNoServerAuth(false)

	clientOnly := f.issue(t, "invoker-1", 99, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	for k, c := range []struct {
		cert, destination, log string
	}{
		{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientOnly.Certificate[0]})),
			cfg.NotificationDestination, "its certificate has no serverAuth"},
		{"c", cfg.NotificationDestination, "its certificate is not PEM"},
	} {
		st := &state{CcfURI: f.srv.URL, APIInvokerID: "invoker-1", Certificate: c.cert, PrivateKey: "k",
			OnboardingSecret: "s"}
		if err := saveState(cfg.State, st); err != nil {
			t.Fatal(err)
		}
		i, err := Start(context.Background(), cfg, "AKMA AF")
		want := "invoker-" + string(rune('2'+k))
		if err != nil || i.ID() != want {
			t.Fatalf("case %d: %v, invoker %q, want %s", k, err, i.ID(), want)
		}
		if s := "State of API invoker invoker-1 set aside: " + c.log + ", for the notifications at " +
			c.destination + "; onboarding again"; !strings.Contains(logs.String(), s) {
			t.Fatalf("no %q in the log:\n%s", s, logs)
		}
	}

	// Another host in notificationDestination: set aside too.
	cfg.NotificationDestination = "https://192.0.2.20/capif/notify"
	i, err := Start(context.Background(), cfg, "AKMA AF")
	if err != nil || i.ID() != "invoker-4" ||
		!strings.Contains(logs.String(), "State of API invoker invoker-3 set aside: its certificate is not for "+
			"192.0.2.20, for the notifications at https://192.0.2.20/capif/notify; onboarding again") {
		t.Fatalf("another host: %v, invoker %q, log:\n%s", err, i.ID(), logs)
	}

	// The right certificate: kept.
	i, err = Start(context.Background(), cfg, "AKMA AF")
	if on, _, _ := f.counts(); err != nil || i.ID() != "invoker-4" || on != 4 {
		t.Fatalf("state kept: %v, invoker %q, onboarded %d", err, i.ID(), on)
	}
}
