// Package pkitest makes the PKI of the K.2 profile for the tests: a CA that
// serves its revocation information, the CRL by LDAP and by HTTP and the OCSP
// responses, and certificates of the AF that point to it.
package pkitest

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

// CA is the CA of the AF with its revocation service: the CRL at LdapURI and
// at HttpURI, and the OCSP responder at OcspURI.
type CA struct {
	Cert                      *x509.Certificate
	Pool                      *x509.CertPool
	LdapURI, HttpURI, OcspURI string

	t         testing.TB
	key       *ecdsa.PrivateKey
	web       *httptest.Server
	directory net.Listener

	mu      sync.Mutex
	serial  int64
	revoked []*big.Int
	noOcsp  bool
	fetches []string
}

// New makes a CA and starts its service on the loopback.
func New(t testing.TB) *CA {
	t.Helper()
	ca := &CA{t: t, serial: 1}
	var err error
	if ca.key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{Organization: []string{"AKMA test"}, CommonName: "AKMA test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	ca.Cert = ca.sign(template, template, &ca.key.PublicKey)
	ca.Pool = x509.NewCertPool()
	ca.Pool.AddCert(ca.Cert)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /akma-ca.crl", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(ca.fetched("http", r.RemoteAddr))
	})
	mux.HandleFunc("POST /ocsp", ca.respond)
	ca.web = httptest.NewServer(mux)
	t.Cleanup(ca.web.Close)
	if ca.directory, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ca.StopLdap)
	go func() {
		for {
			conn, err := ca.directory.Accept()
			if err != nil {
				return
			}
			go ca.serveLdap(conn)
		}
	}()
	ca.HttpURI, ca.OcspURI = ca.web.URL+"/akma-ca.crl", ca.web.URL+"/ocsp"
	ca.LdapURI = "ldap://" + ca.directory.Addr().String() +
		"/CN=AKMA%20test%20CA,O=AKMA%20test?certificateRevocationList;binary"
	return ca
}

func (ca *CA) sign(template, issuer *x509.Certificate, key any) *x509.Certificate {
	ca.t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key, ca.key)
	if err != nil {
		ca.t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		ca.t.Fatal(err)
	}
	return cert
}

// Issue issues the certificate of an AF for name, with one CRL distribution
// point, with the ldap:// name and then the http:// one, and the OCSP
// responder in the authority information access.
func (ca *CA) Issue(name string) tls.Certificate {
	ca.t.Helper()
	return ca.IssueWith(name, ca.LdapURI, ca.HttpURI)
}

// IssueWith is Issue with the names of the distribution point; without
// names, the certificate has neither a distribution point nor a responder.
func (ca *CA) IssueWith(name string, points ...string) tls.Certificate {
	ca.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		ca.t.Fatal(err)
	}
	ca.mu.Lock()
	ca.serial++
	serial := ca.serial
	ca.mu.Unlock()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{Organization: []string{"AKMA test"}, CommonName: name},
		DNSNames: []string{name}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if len(points) > 0 {
		template.OCSPServer = []string{ca.OcspURI}
		template.ExtraExtensions = []pkix.Extension{ca.distributionPoint(points)}
	}
	leaf := ca.sign(template, ca.Cert, &key.PublicKey)
	return tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf}
}

// distributionPoint is one CRL distribution point with several names
// (RFC 5280 cl. 4.2.1.13); crypto/x509 writes one point per name.
func (ca *CA) distributionPoint(names []string) pkix.Extension {
	type pointName struct {
		FullName []asn1.RawValue `asn1:"optional,tag:0"`
	}
	type point struct {
		Name pointName `asn1:"optional,tag:0"`
	}
	var p point
	for _, name := range names {
		p.Name.FullName = append(p.Name.FullName,
			asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(name)})
	}
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 31}, Value: ca.marshal([]point{p})}
}

func (ca *CA) marshal(v any) []byte {
	der, err := asn1.Marshal(v)
	if err != nil {
		ca.t.Error(err)
	}
	return der
}

// Revoke revokes a certificate: in the CRL and in the OCSP responses from now
// on.
func (ca *CA) Revoke(cert tls.Certificate) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.revoked = append(ca.revoked, cert.Leaf.SerialNumber)
}

func (ca *CA) isRevoked(serial *big.Int) bool {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return slices.ContainsFunc(ca.revoked, func(r *big.Int) bool { return r.Cmp(serial) == 0 })
}

// Response is the OCSP response of a certificate, valid until nextUpdate.
func (ca *CA) Response(serial *big.Int, nextUpdate time.Time) []byte {
	status := ocsp.Good
	if ca.isRevoked(serial) {
		status = ocsp.Revoked
	}
	der, err := ocsp.CreateResponse(ca.Cert, ca.Cert, ocsp.Response{
		Status: status, SerialNumber: serial, IssuerHash: crypto.SHA256,
		ThisUpdate: time.Now().Add(-time.Hour), NextUpdate: nextUpdate,
		RevokedAt: time.Now().Add(-time.Minute), RevocationReason: ocsp.KeyCompromise,
	}, ca.key)
	if err != nil {
		ca.t.Error(err)
	}
	return der
}

func (ca *CA) respond(w http.ResponseWriter, r *http.Request) {
	ca.mu.Lock()
	off := ca.noOcsp
	ca.mu.Unlock()
	body, err := io.ReadAll(r.Body)
	if err != nil || off {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	req, err := ocsp.ParseRequest(body)
	if err != nil {
		ca.t.Errorf("OCSP request: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/ocsp-response")
	_, _ = w.Write(ca.Response(req.SerialNumber, time.Now().Add(time.Hour)))
}

// Files writes the certificate, its key and the certificate of the CA, in PEM.
func (ca *CA) Files(cert tls.Certificate) (certFile, keyFile, caFile string) {
	ca.t.Helper()
	dir := ca.t.TempDir()
	write := func(name, kind string, der []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
			ca.t.Fatal(err)
		}
		return path
	}
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		ca.t.Fatal(err)
	}
	return write("af.pem", "CERTIFICATE", cert.Certificate[0]), write("af.key", "PRIVATE KEY", key),
		write("ca.pem", "CERTIFICATE", ca.Cert.Raw)
}

// StopOcsp makes the responder answer 503.
func (ca *CA) StopOcsp() {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ca.noOcsp = true
}

// StopHttp stops the CRL by HTTP and the responder.
func (ca *CA) StopHttp() { ca.web.Close() }

// StopLdap stops the directory.
func (ca *CA) StopLdap() { _ = ca.directory.Close() }

// Fetches are the fetches of the CRL, in order: "ldap" or "http" and the
// address of the reader.
func (ca *CA) Fetches() []string {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return slices.Clone(ca.fetches)
}

// fetched notes a fetch and returns the CRL of the moment.
func (ca *CA) fetched(by, from string) []byte {
	host, _, _ := net.SplitHostPort(from)
	ca.mu.Lock()
	ca.fetches = append(ca.fetches, by+" "+host)
	list := &x509.RevocationList{
		Number: big.NewInt(int64(len(ca.fetches))), ThisUpdate: time.Now().Add(-time.Minute),
		NextUpdate: time.Now().Add(time.Hour),
	}
	for _, serial := range ca.revoked {
		list.RevokedCertificateEntries = append(list.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: serial, RevocationTime: time.Now().Add(-time.Minute)})
	}
	ca.mu.Unlock()
	der, err := x509.CreateRevocationList(rand.Reader, list, ca.Cert, ca.key)
	if err != nil {
		ca.t.Error(err)
	}
	return der
}

// serveLdap answers the bind and the search of the CRL of the CA (RFC 4511
// cl. 4.2 and 4.5), in the DER of encoding/asn1.
func (ca *CA) serveLdap(conn net.Conn) {
	defer conn.Close()
	type result struct {
		Code            asn1.Enumerated
		Name, Diagnosis []byte
	}
	type attribute struct {
		Type   []byte
		Values [][]byte `asn1:"set"`
	}
	type entry struct {
		Name       []byte
		Attributes []attribute
	}
	reply := func(id int, tag byte, v any) {
		op := ca.marshal(v)
		op[0] = tag // [APPLICATION n], constructed
		_, _ = conn.Write(ca.marshal(struct {
			ID int
			Op asn1.RawValue
		}{id, asn1.RawValue{FullBytes: op}}))
	}
	for {
		id, op, err := readLdap(conn)
		if err != nil {
			return
		}
		switch op.Tag {
		case 0:
			reply(id, 0x61, result{})
		case 3:
			if bytes.Contains(op.Bytes, []byte("CN=AKMA test CA,O=AKMA test")) {
				crl := ca.fetched("ldap", conn.RemoteAddr().String())
				reply(id, 0x64, entry{Name: []byte("CN=AKMA test CA,O=AKMA test"), Attributes: []attribute{
					{Type: []byte("certificateRevocationList;binary"), Values: [][]byte{crl}},
				}})
			}
			reply(id, 0x65, result{})
		default:
			return
		}
	}
}

// readLdap reads an LDAPMessage: its messageID and its protocolOp.
func readLdap(r io.Reader) (id int, op asn1.RawValue, err error) {
	head := make([]byte, 2)
	if _, err = io.ReadFull(r, head); err != nil {
		return
	}
	n := int(head[1])
	if n >= 0x80 {
		size := make([]byte, n&0x7f)
		if _, err = io.ReadFull(r, size); err != nil {
			return
		}
		head, n = append(head, size...), int(new(big.Int).SetBytes(size).Int64())
	}
	body := make([]byte, n)
	if _, err = io.ReadFull(r, body); err != nil {
		return
	}
	message := struct {
		ID int
		Op asn1.RawValue
	}{}
	_, err = asn1.Unmarshal(append(head, body...), &message)
	return message.ID, message.Op, err
}
