package capif

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/florianoneto07/akma-free5gc/af/af/internal/logger"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/models"
)

// maxNotificationBody bounds the body of a notification.
const maxNotificationBody = 64 << 10

// revokedAPI is a service API whose authorization the CAPIF core function
// revoked, at an AEF, or at any AEF when the notification names none.
type revokedAPI struct {
	aefID, apiID string
}

// servesNotifications checks that the certificate of a state also serves
// the notifications at destination: serverAuth (TS 33.310 cl. 6.1.3a), and
// the host of the URI, as of any HTTPS server.
func servesNotifications(st *state, destination string) error {
	block, _ := pem.Decode([]byte(st.Certificate))
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("its certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("its certificate: %w", err)
	}
	if !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return errors.New("its certificate has no serverAuth")
	}
	u, err := url.Parse(destination)
	if err != nil {
		return err
	}
	if cert.VerifyHostname(u.Hostname()) != nil {
		return fmt.Errorf("its certificate is not for %s", u.Hostname())
	}
	return nil
}

// serveNotifications serves the notifications of the CAPIF core function at
// notificationListen, on the path of the notificationDestination (TS 29.222
// cl. 8.5.3.2), in mutual TLS: the certificate of the API invoker, and a
// client certificate of the CA of the CAPIF core function (TS 33.122
// cl. 6.3.1.1), for the host of ccfUri.
func (i *Invoker) serveNotifications() error {
	u, err := url.Parse(i.cfg.NotificationDestination)
	if err != nil {
		return fmt.Errorf("notificationDestination: %w", err)
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	ln, err := net.Listen("tcp", i.cfg.NotificationListen)
	if err != nil {
		return fmt.Errorf("notificationListen: %w", err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+path, i.serveNotification)
	tc := i.tlsConfig()
	tc.ClientCAs = i.pool
	tc.ClientAuth = tls.RequireAndVerifyClientCert
	// The revocation of the CCF: by the OCSP response that it sends in
	// TLS 1.3, or by the CRL (TS 33.310 cl. 6.1b and 6.3.1).
	tc.VerifyConnection = i.crl.VerifyClient
	// The certificate of the API invoker with its OCSP response, in TLS 1.2
	// and 1.3 (RFC 6066 cl. 8; RFC 8446 cl. 4.4.2.1): without Certificates,
	// crypto/tls calls GetCertificate in every handshake.
	tc.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if s := i.stapler.Load(); s != nil {
			return s.GetCertificate(hello)
		}
		return nil, errors.New("no certificate of the API invoker")
	}
	i.notify = &http.Server{
		Handler:           mux,
		TLSConfig:         tc,
		ReadHeaderTimeout: requestTimeout,
		ErrorLog:          log.New(serverLog{}, "", 0),
	}
	i.notifyAddr = ln.Addr().String()
	go func(srv *http.Server) {
		if err := srv.ServeTLS(ln, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.CapifLog.Errorf("CCF notifications at %s: %v", ln.Addr(), err)
		}
	}(i.notify)
	logger.CapifLog.Infof("CCF notifications served at %s", i.notifyAddr)
	return nil
}

// NotificationAddr returns the address at which the AF serves the
// notifications of the CAPIF core function, "" without it.
func (i *Invoker) NotificationAddr() string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.notifyAddr
}

// stopNotifications stops the server of the notifications.
func (i *Invoker) stopNotifications(ctx context.Context) {
	if i.notify == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := i.notify.Shutdown(ctx); err != nil {
		_ = i.notify.Close()
	}
}

// serverLog takes the errors of the server of the notifications, such as a
// refused handshake, to the log.
type serverLog struct{}

func (serverLog) Write(p []byte) (int, error) {
	logger.CapifLog.Warnf("CCF notifications: %s", strings.TrimSpace(string(p)))
	return len(p), nil
}

// fromCCF says whether the client of a request is the CAPIF core function: a
// certificate of its CA, valid for the host of ccfUri.
func (i *Invoker) fromCCF(r *http.Request) bool {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		return false
	}
	u, err := url.Parse(i.cfg.CcfURI)
	return err == nil && r.TLS.VerifiedChains[0][0].VerifyHostname(u.Hostname()) == nil
}

// serveNotification serves a SecurityNotification of the CAPIF core
// function: the revocation of the authorization of the API invoker for
// service APIs (TS 29.222 cl. 5.6.2.5.2, 8.5.3.2.2 and table 8.5.4.2.4-1).
func (i *Invoker) serveNotification(w http.ResponseWriter, r *http.Request) {
	refuse := func(pd *models.ProblemDetails) {
		reason := pd.Detail
		if len(pd.InvalidParams) > 0 {
			reason = pd.InvalidParams[0].Param + ": " + pd.InvalidParams[0].Reason
		}
		logger.CapifLog.Warnf("CCF notification refused: %d %s, %s", pd.Status, pd.Cause, reason)
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(int(pd.Status))
		_ = json.NewEncoder(w).Encode(pd)
	}
	if !i.fromCCF(r) {
		who := "no certificate"
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			who = "certificate of " + r.TLS.PeerCertificates[0].Subject.CommonName
		}
		refuse(&models.ProblemDetails{Title: "Forbidden", Status: http.StatusForbidden,
			Detail: "not the CCF (" + who + ")"})
		return
	}
	// TS 29.122 table 5.2.6-1: 415 for a body format the server does not
	// support.
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil ||
		mediaType != "application/json" {
		refuse(&models.ProblemDetails{Title: "Unsupported Media Type", Status: http.StatusUnsupportedMediaType,
			Detail: "the request body must be application/json"})
		return
	}
	var n models.CapifSecurityNotification
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxNotificationBody)).Decode(&n); err != nil {
		refuse(openapi.ProblemDetailsMalformedReqSyntax(err.Error()))
		return
	}
	bad := func(cause, param, reason string) {
		refuse(&models.ProblemDetails{Title: "Bad Request", Status: http.StatusBadRequest, Cause: cause,
			InvalidParams: []models.InvalidParam{{Param: param, Reason: reason}}})
	}
	switch {
	case n.ApiInvokerId == "":
		bad("MANDATORY_IE_MISSING", "/apiInvokerId", "required")
		return
	case len(n.ApiIds) == 0:
		bad("MANDATORY_IE_MISSING", "/apiIds", "required")
		return
	case n.Cause == "":
		bad("MANDATORY_IE_MISSING", "/cause", "required")
		return
	}
	for k, api := range n.ApiIds {
		if api == "" {
			bad("MANDATORY_IE_INCORRECT", fmt.Sprintf("/apiIds/%d", k), "empty")
			return
		}
	}
	if !i.revoke(n) {
		bad("MANDATORY_IE_INCORRECT", "/apiInvokerId", "not this API invoker")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// revoke keeps the service APIs of a notification of the API invoker as
// revoked and discards the access token: the AF requests no K_AF through
// them any more. It is false for a notification of another API invoker.
func (i *Invoker) revoke(n models.CapifSecurityNotification) bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.st == nil || n.ApiInvokerId != i.st.APIInvokerID {
		return false
	}
	if i.revoked == nil {
		i.revoked = make(map[revokedAPI]models.CapifCause)
	}
	for _, api := range n.ApiIds {
		i.revoked[revokedAPI{aefID: n.AefId, apiID: api}] = n.Cause
	}
	i.token = ""
	logger.CapifLog.Warnf("Authorization of API invoker %s revoked by the CCF for %s (%s): access token discarded",
		n.ApiInvokerId, strings.Join(n.ApiIds, ", "), n.Cause)
	return true
}

// revocation returns why the AKMA API at the AEF in use is revoked, if it
// is. i.mu is held.
func (i *Invoker) revocation() (models.CapifCause, bool) {
	if i.apiID == "" {
		return "", false
	}
	for _, aef := range []string{i.aefID, ""} {
		if cause, ok := i.revoked[revokedAPI{aefID: aef, apiID: i.apiID}]; ok {
			return cause, true
		}
	}
	return "", false
}
