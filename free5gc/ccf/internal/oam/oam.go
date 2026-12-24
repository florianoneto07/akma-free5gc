// Package oam holds the operations of the operator on the CCF, outside the
// CAPIF APIs: the revocation of the authorization of an API invoker decided
// by the CCF (TS 23.222 cl. 8.23.4), asked by the API management function on
// CAPIF-5.
package oam

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/pkg/factory"
	"github.com/free5gc/openapi/sbitls"
)

// Prefix is the API of the operations of the operator, on CAPIF-5.
const Prefix = "/ccf-oam/v1"

// Revocation asks the CCF to revoke the authorization of an API invoker for
// the service APIs named ApiNames, or, without them, for every API of its
// profile that the API provider of the API management function published.
type Revocation struct {
	ApiInvokerId string   `json:"apiInvokerId"`
	ApiNames     []string `json:"apiNames,omitempty"`
}

// AefAnswer is the answer of an API exposing function to
// Revoke_Authorization (TS 29.222 cl. 6.2.2.3): its HTTP status, or the error
// when it did not answer.
type AefAnswer struct {
	AefId  string `json:"aefId"`
	Status int    `json:"status,omitempty"`
	Error  string `json:"error,omitempty"`
}

// RevocationResult is the answer of the CCF to a Revocation.
type RevocationResult struct {
	ApiInvokerId string      `json:"apiInvokerId"`
	Aefs         []AefAnswer `json:"aefs"`
}

// Client is a client of CAPIF-5 with the certificate of an API management
// function: it connects to the address of capif5 and checks the CCF by the
// name of the internal interface, with the CA of the operator (TS 33.122
// cl. 6.6), and its revocation, by its OCSP response or the CRL (TS 33.310
// cl. 6.1a, 6.1b and 6.3.1).
type Client struct {
	root string
	http *http.Client
}

// NewClient returns a client of CAPIF-5 of the CCF of cfg, with the client
// certificate in certFile and keyFile; the check of the revocation logs to
// log.
func NewClient(cfg *factory.Config, certFile, keyFile string, log sbitls.Logger) (*Client, error) {
	conf := cfg.Configuration
	if conf.Capif5 == nil {
		return nil, fmt.Errorf("no capif5 in the configuration")
	}
	if !conf.Internal.Tls() {
		return nil, fmt.Errorf("no TLS on the internal interface: CAPIF-5 has its certificate")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("the client certificate: %w", err)
	}
	pem, err := os.ReadFile(conf.Internal.Ca)
	if err != nil {
		return nil, fmt.Errorf("internal.ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("internal.ca: no certificate")
	}
	addr := conf.Capif5.Addr()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			Certificates:     []tls.Certificate{cert},
			RootCAs:          pool,
			ServerName:       conf.Internal.Fqdn,
			MinVersion:       tls.VersionTLS12,
			VerifyConnection: sbitls.NewCrlChecker(log).VerifyServer,
		},
		// The name of the CCF may resolve to the internal interface, as on
		// the host of the CCF: the connection goes to CAPIF-5.
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		ForceAttemptHTTP2: true,
	}
	return &Client{
		root: "https://" + net.JoinHostPort(conf.Internal.Fqdn, strconv.Itoa(conf.Capif5.Port)),
		http: &http.Client{Transport: transport, Timeout: 30 * time.Second},
	}, nil
}

// Revoke posts a revocation and returns the status and the body of the
// answer.
func (c *Client) Revoke(ctx context.Context, r Revocation) (int, []byte, error) {
	body, err := json.Marshal(r)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.root+Prefix+"/revocations", bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	rsp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer rsp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(rsp.Body, 1<<20))
	if err != nil {
		return 0, nil, err
	}
	return rsp.StatusCode, out, nil
}
