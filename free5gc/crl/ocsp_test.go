package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	_ "crypto/md5" //nolint:gosec // a hash that the responder refuses
	"crypto/rand"
	"crypto/rsa"
	_ "crypto/sha1" //nolint:gosec // a hash that the responder refuses
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

var (
	oidSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidMD5    = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 5}
	oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
)

// testCA is a CA of the responder, with its files in dir.
type testCA struct {
	name                            string
	dir                             string
	cert                            *x509.Certificate
	key                             *ecdsa.PrivateKey
	certFile                        string
	responder                       *x509.Certificate
	responderFile, responderKeyFile string
}

func writePEM(t *testing.T, path, kind string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newTestCA(t *testing.T, dir, name string) *testCA {
	t.Helper()
	return newTestCASubject(t, dir, name, pkix.Name{CommonName: name + " test CA"})
}

func newTestCASubject(t *testing.T, dir, name string, subject pkix.Name) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               subject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	ca := &testCA{name: name, dir: dir, cert: cert, key: key, certFile: filepath.Join(dir, name+".pem")}
	writePEM(t, ca.certFile, "CERTIFICATE", der)
	ca.responder, ca.responderFile, ca.responderKeyFile = ca.issueResponder(t, responderOptions{})
	return ca
}

type responderOptions struct {
	noEKU, rsa, expired bool
	file                string // the name of its files; default <CA>-ocsp
}

// issueResponder issues the OCSP responder certificate of the CA (RFC 6960
// cl. 4.2.2.2).
func (ca *testCA) issueResponder(t *testing.T, o responderOptions) (*x509.Certificate, string, string) {
	t.Helper()
	var key crypto.Signer
	var err error
	if o.rsa {
		key, err = rsa.GenerateKey(rand.Reader, 2048)
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: ca.name + " test CA OCSP responder"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
	}
	if o.noEKU {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}
	if o.expired {
		template.NotAfter = time.Now().Add(-time.Minute)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	keyDer, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if o.file == "" {
		o.file = ca.name + "-ocsp"
	}
	certFile, keyFile := filepath.Join(ca.dir, o.file+".pem"), filepath.Join(ca.dir, o.file+".key")
	writePEM(t, certFile, "CERTIFICATE", der)
	writePEM(t, keyFile, "PRIVATE KEY", keyDer)
	return cert, certFile, keyFile
}

func (ca *testCA) config() caConfig {
	return caConfig{Name: ca.name, Certificate: ca.certFile, Responder: ca.responderFile, ResponderKey: ca.responderKeyFile}
}

// crl returns a CRL of the CA, signed by signer (the CA by default).
func (ca *testCA) crl(t *testing.T, signer *testCA, thisUpdate, nextUpdate time.Time, entries ...x509.RevocationListEntry) []byte {
	t.Helper()
	if signer == nil {
		signer = ca
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(time.Now().UnixNano()), ThisUpdate: thisUpdate, NextUpdate: nextUpdate,
		RevokedCertificateEntries: entries,
	}, signer.cert, signer.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// writeCRL writes the CRL file of the CA, with a new modification time.
func (ca *testCA) writeCRL(t *testing.T, der []byte) {
	t.Helper()
	path := filepath.Join(ca.dir, ca.name+".crl")
	modTime := time.Now()
	if info, err := os.Stat(path); err == nil && !info.ModTime().Before(modTime) {
		modTime = info.ModTime().Add(time.Second)
	}
	if err := os.WriteFile(path, der, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, modTime, modTime); err != nil {
		t.Fatal(err)
	}
}

func entry(serial int64, at time.Time, reason int) x509.RevocationListEntry {
	return x509.RevocationListEntry{SerialNumber: big.NewInt(serial), RevocationTime: at, ReasonCode: reason}
}

// id is the CertID of a serial number of the CA.
func (ca *testCA) id(t *testing.T, serial int64, hash crypto.Hash, oid asn1.ObjectIdentifier) certID {
	t.Helper()
	h, err := issuerHashes(ca.cert, hash)
	if err != nil {
		t.Fatal(err)
	}
	return certID{
		HashAlgorithm:  pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: asn1.NullRawValue},
		IssuerNameHash: h[0], IssuerKeyHash: h[1], SerialNumber: big.NewInt(serial),
	}
}

func (ca *testCA) id256(t *testing.T, serial int64) certID {
	return ca.id(t, serial, crypto.SHA256, oidSHA256)
}

// request makes an OCSPRequest of the CertIDs.
func request(t *testing.T, extensions []pkix.Extension, ids ...certID) []byte {
	t.Helper()
	list := make([]singleRequest, len(ids))
	for i, id := range ids {
		list[i] = singleRequest{ReqCert: id}
	}
	der, err := asn1.Marshal(ocspRequest{TBSRequest: tbsRequest{RequestList: list, Extensions: extensions}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// The response as the test reads it, with the extensions.

type testSingleResponse struct {
	CertID     asn1.RawValue
	CertStatus asn1.RawValue
	ThisUpdate time.Time        `asn1:"generalized"`
	NextUpdate time.Time        `asn1:"optional,generalized,explicit,tag:0"`
	Extensions []pkix.Extension `asn1:"optional,explicit,tag:1"`
}

type testResponseData struct {
	Version     int `asn1:"optional,explicit,default:0,tag:0"`
	ResponderID asn1.RawValue
	ProducedAt  time.Time `asn1:"generalized"`
	Responses   []testSingleResponse
	Extensions  []pkix.Extension `asn1:"optional,explicit,tag:1"`
}

type parsed struct {
	status int
	basic  basicResponse
	data   testResponseData
}

func parse(t *testing.T, der []byte) parsed {
	t.Helper()
	var resp ocspResponse
	if rest, err := asn1.Unmarshal(der, &resp); err != nil || len(rest) > 0 {
		t.Fatalf("response not readable: %v", err)
	}
	p := parsed{status: int(resp.ResponseStatus)}
	if p.status != 0 {
		if !bytes.Equal(der, []byte{0x30, 0x03, 0x0a, 0x01, byte(p.status)}) {
			t.Errorf("error response %x", der)
		}
		return p
	}
	if !resp.ResponseBytes.ResponseType.Equal(oidOCSPBasic) {
		t.Fatalf("response type %v", resp.ResponseBytes.ResponseType)
	}
	if rest, err := asn1.Unmarshal(resp.ResponseBytes.Response, &p.basic); err != nil || len(rest) > 0 {
		t.Fatalf("basic response not readable: %v", err)
	}
	if rest, err := asn1.Unmarshal(p.basic.TBSResponseData.FullBytes, &p.data); err != nil || len(rest) > 0 {
		t.Fatalf("response data not readable: %v", err)
	}
	return p
}

// tag is the CertStatus of a response: 0 good, 1 revoked, 2 unknown.
func (p parsed) tag(i int) int { return p.data.Responses[i].CertStatus.Tag }

type testLog struct {
	*logger
	buf *bytes.Buffer
}

func newTestLog() testLog {
	buf := &bytes.Buffer{}
	return testLog{logger: &logger{file: buf}, buf: buf}
}

func (l testLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

func (l testLog) count(text string) int { return strings.Count(l.String(), text) }

// lab has two CAs, sba-ca and ccf-ca, with their CRLs.
type lab struct {
	dir      string
	sba, ccf *testCA
	log      testLog
	r        *responder
}

func newLab(t *testing.T) *lab {
	t.Helper()
	dir := t.TempDir()
	l := &lab{dir: dir, sba: newTestCA(t, dir, "sba-ca"), ccf: newTestCA(t, dir, "ccf-ca"), log: newTestLog()}
	now := time.Now()
	l.sba.writeCRL(t, l.sba.crl(t, nil, now.Add(-time.Minute), now.Add(7*24*time.Hour),
		entry(2, now.Add(-time.Hour), 1), entry(3, now.Add(-2*time.Hour), 0)))
	l.ccf.writeCRL(t, l.ccf.crl(t, nil, now.Add(-time.Minute), now.Add(30*time.Minute), entry(6, now.Add(-time.Hour), 4)))
	var err error
	if l.r, err = newResponder(dir, []caConfig{l.sba.config(), l.ccf.config()}, l.log.logger); err != nil {
		t.Fatal(err)
	}
	return l
}

func TestResponderStatuses(t *testing.T) {
	l := newLab(t)
	now := time.Now()
	ids := []certID{l.sba.id256(t, 1), l.sba.id256(t, 2), l.sba.id256(t, 3), l.sba.id256(t, 99)}
	der := l.r.respond(request(t, nil, ids...), "192.0.2.1:1000", "POST")
	p := parse(t, der)
	if p.status != 0 || len(p.data.Responses) != 4 {
		t.Fatalf("status %d, %d responses", p.status, len(p.data.Responses))
	}
	for i, want := range []int{0, 1, 1, 0} {
		single := p.data.Responses[i]
		if p.tag(i) != want {
			t.Errorf("serial %v: status %d, want %d", ids[i].SerialNumber, p.tag(i), want)
		}
		id, err := asn1.Marshal(ids[i])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(single.CertID.FullBytes, id) {
			t.Errorf("CertID %d not repeated", i)
		}
		if !single.ThisUpdate.Equal(p.data.ProducedAt) || single.ThisUpdate.Before(now.Add(-time.Second).Truncate(time.Second)) ||
			single.ThisUpdate.After(time.Now()) {
			t.Errorf("thisUpdate %v, producedAt %v", single.ThisUpdate, p.data.ProducedAt)
		}
		if !single.NextUpdate.Equal(single.ThisUpdate.Add(time.Hour)) {
			t.Errorf("nextUpdate %v, thisUpdate %v", single.NextUpdate, single.ThisUpdate)
		}
		if len(single.Extensions) != 0 {
			t.Errorf("SingleResponse %d with extensions", i)
		}
	}
	// The revocation: the time and, only when the entry has it, the reason.
	var withReason struct {
		At     time.Time       `asn1:"generalized"`
		Reason asn1.Enumerated `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.UnmarshalWithParams(p.data.Responses[1].CertStatus.FullBytes, &withReason, "tag:1"); err != nil {
		t.Fatal(err)
	}
	if at := now.Add(-time.Hour); withReason.Reason != 1 || withReason.At.After(at) || withReason.At.Before(at.Add(-2*time.Second)) {
		t.Errorf("revoked at %v, reason %d", withReason.At, withReason.Reason)
	}
	var withoutReason struct {
		At   time.Time     `asn1:"generalized"`
		Rest asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.UnmarshalWithParams(p.data.Responses[2].CertStatus.FullBytes, &withoutReason, "tag:1"); err != nil {
		t.Fatal(err)
	}
	if len(withoutReason.Rest.FullBytes) != 0 {
		t.Error("a reason without the reasonCode in the CRL entry")
	}

	// Signed by the responder of the CA: byName, ECDSA with SHA-384 without
	// parameters, its certificate in certs, no extensions.
	if p.data.Version != 0 || len(p.data.Extensions) != 0 {
		t.Errorf("version %d, %d extensions", p.data.Version, len(p.data.Extensions))
	}
	id := p.data.ResponderID
	if id.Class != asn1.ClassContextSpecific || id.Tag != 1 || !bytes.Equal(id.Bytes, l.sba.responder.RawSubject) {
		t.Errorf("ResponderID %x", id.FullBytes)
	}
	algorithm := p.basic.SignatureAlgorithm
	if !algorithm.Algorithm.Equal(oidECDSAWithSHA384) || len(algorithm.Parameters.FullBytes) != 0 {
		t.Errorf("signature algorithm %v %x", algorithm.Algorithm, algorithm.Parameters.FullBytes)
	}
	if len(p.basic.Certs) != 1 || !bytes.Equal(p.basic.Certs[0].FullBytes, l.sba.responder.Raw) {
		t.Error("certs without the responder certificate")
	}

	// The independent implementation reads it.
	for _, c := range []struct {
		serial int64
		status int
		reason int
	}{{1, ocsp.Good, 0}, {2, ocsp.Revoked, ocsp.KeyCompromise}, {3, ocsp.Revoked, ocsp.Unspecified}} {
		resp, err := ocsp.ParseResponseForCert(der, &x509.Certificate{SerialNumber: big.NewInt(c.serial)}, l.sba.cert)
		if err != nil {
			t.Fatalf("serial %d: %v", c.serial, err)
		}
		if resp.Status != c.status || (c.status == ocsp.Revoked && resp.RevocationReason != c.reason) {
			t.Errorf("serial %d: status %d, reason %d", c.serial, resp.Status, resp.RevocationReason)
		}
		if resp.Certificate == nil || !resp.Certificate.Equal(l.sba.responder) || resp.IssuerHash != crypto.SHA256 {
			t.Errorf("serial %d: responder %v, hash %v", c.serial, resp.Certificate != nil, resp.IssuerHash)
		}
	}
	if n := l.log.count("OCSP request from 192.0.2.1:1000 by POST: sba-ca serial "); n != 4 {
		t.Errorf("%d lines of the request: %s", n, l.log)
	}
	if !strings.Contains(l.log.String(), "OCSP request from 192.0.2.1:1000 by POST: sba-ca serial 2 revoked") {
		t.Errorf("log %s", l.log)
	}
}

func TestResponderCertIDs(t *testing.T) {
	l := newLab(t)
	other := newTestCA(t, t.TempDir(), "other")
	respond := func(ids ...certID) parsed {
		return parse(t, l.r.respond(request(t, nil, ids...), "test", "POST"))
	}

	// SHA-384, as SHA-256.
	p := respond(l.sba.id(t, 2, crypto.SHA384, oidSHA384), l.sba.id(t, 1, crypto.SHA384, oidSHA384))
	if p.status != 0 || p.tag(0) != 1 || p.tag(1) != 0 {
		t.Errorf("SHA-384: status %d", p.status)
	}
	resp, err := ocsp.ParseResponseForCert(l.r.respond(request(t, nil, l.sba.id(t, 1, crypto.SHA384, oidSHA384)), "test", "POST"),
		&x509.Certificate{SerialNumber: big.NewInt(1)}, l.sba.cert)
	if err != nil || resp.IssuerHash != crypto.SHA384 {
		t.Errorf("SHA-384 read by x/crypto/ocsp: %v", err)
	}

	// The CAs mixed: the responder of the first known one signs, the others
	// are unknown.
	p = respond(other.id256(t, 1), l.ccf.id256(t, 6), l.sba.id256(t, 2))
	if p.status != 0 || p.tag(0) != 2 || p.tag(1) != 1 || p.tag(2) != 2 {
		t.Errorf("mixed: status %d", p.status)
	}
	if !bytes.Equal(p.data.ResponderID.Bytes, l.ccf.responder.RawSubject) {
		t.Error("mixed: not signed by the responder of the first known CA")
	}
	// The CRL of ccf-ca ends in 30 min: so does the response.
	if next := p.data.Responses[1].NextUpdate; next.After(time.Now().Add(31 * time.Minute)) {
		t.Errorf("nextUpdate %v after the one of the CRL", next)
	}

	// Only issuers that it does not serve: unknown, by the first CA.
	p = respond(other.id256(t, 1), other.id256(t, 2))
	if p.status != 0 || p.tag(0) != 2 || p.tag(1) != 2 || !bytes.Equal(p.data.ResponderID.Bytes, l.sba.responder.RawSubject) {
		t.Errorf("unknown issuers: status %d", p.status)
	}
	if !strings.Contains(l.log.String(), "unknown issuer serial 1 unknown") {
		t.Errorf("log %s", l.log)
	}

	// SHA-1 and MD5: unauthorized, for the whole request.
	for name, id := range map[string]certID{
		"SHA-1": l.sba.id(t, 1, crypto.SHA1, oidSHA1),
		"MD5":   l.sba.id(t, 1, crypto.MD5, oidMD5),
	} {
		if p = respond(l.sba.id256(t, 1), id); p.status != statusUnauthorized {
			t.Errorf("%s: status %d", name, p.status)
		}
		if !strings.Contains(l.log.String(), "unauthorized: CertID hash "+name) {
			t.Errorf("log %s", l.log)
		}
	}
}

func TestResponderMalformed(t *testing.T) {
	l := newLab(t)
	good := request(t, nil, l.sba.id256(t, 1))
	critical := []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}}
	singleCritical, err := asn1.Marshal(ocspRequest{TBSRequest: tbsRequest{RequestList: []singleRequest{
		{ReqCert: l.sba.id256(t, 1), Extensions: critical},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	empty, err := asn1.Marshal(struct {
		TBS struct{ List []singleRequest }
	}{})
	if err != nil {
		t.Fatal(err)
	}
	for name, der := range map[string][]byte{
		"not DER":                          []byte("not an OCSP request"),
		"trailing data":                    append(append([]byte{}, good...), 0),
		"truncated":                        good[:len(good)-1],
		"empty":                            {},
		"no CertID":                        empty,
		"critical extension":               request(t, critical, l.sba.id256(t, 1)),
		"critical extension of the CertID": singleCritical,
	} {
		if p := parse(t, l.r.respond(der, "test", "POST")); p.status != statusMalformedRequest {
			t.Errorf("%s: status %d", name, p.status)
		}
	}
	if !strings.Contains(l.log.String(), "malformedRequest: unknown critical extension 1.2.3.4 of a CertID") {
		t.Errorf("log %s", l.log)
	}

	// Answered: the nonce, critical or not, a non-critical extension, and a
	// signed request, whose signature is not checked.
	nonce := []pkix.Extension{{Id: oidOCSPNonce, Critical: true, Value: []byte{4, 2, 1, 2}}}
	known := []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Value: []byte{5, 0}}}
	signed, err := asn1.Marshal(ocspRequest{
		TBSRequest:        tbsRequest{RequestList: []singleRequest{{ReqCert: l.sba.id256(t, 1)}}},
		OptionalSignature: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: []byte{5, 0}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, der := range map[string][]byte{
		"nonce":            request(t, nonce, l.sba.id256(t, 1)),
		"non-critical":     request(t, known, l.sba.id256(t, 1)),
		"signed":           signed,
		"by x/crypto/ocsp": mustRequest(t, l.sba, 1),
	} {
		p := parse(t, l.r.respond(der, "test", "POST"))
		if p.status != 0 || p.tag(0) != 0 || len(p.data.Extensions) != 0 {
			t.Errorf("%s: status %d", name, p.status)
		}
	}
}

// mustRequest is the request of x/crypto/ocsp, with SHA-256.
func mustRequest(t *testing.T, ca *testCA, serial int64) []byte {
	t.Helper()
	der, err := ocsp.CreateRequest(&x509.Certificate{SerialNumber: big.NewInt(serial)}, ca.cert,
		&ocsp.RequestOptions{Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestResponderCRL(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t, dir, "sba-ca")
	other := newTestCA(t, t.TempDir(), "sba-ca")
	log := newTestLog()
	r, err := newResponder(dir, []caConfig{ca.config()}, log.logger)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r.now = func() time.Time { return now }
	ask := func(serial int64) parsed {
		return parse(t, r.respond(request(t, nil, ca.id256(t, serial)), "test", "GET"))
	}

	// Missing at the start: tryLater until it is there.
	if !strings.Contains(log.String(), "No valid CRL of sba-ca: tryLater") {
		t.Errorf("log %s", log)
	}
	if p := ask(1); p.status != statusTryLater || !strings.Contains(log.String(), "tryLater: no valid CRL of sba-ca") {
		t.Errorf("without the CRL: status %d", p.status)
	}
	ca.writeCRL(t, ca.crl(t, nil, now.Add(-time.Minute), now.Add(7*24*time.Hour)))
	if p := ask(2); p.status != 0 || p.tag(0) != 0 {
		t.Errorf("after the CRL: status %d", p.status)
	}
	if !strings.Contains(log.String(), "CRL of sba-ca loaded: 0 revoked, next update ") {
		t.Errorf("log %s", log)
	}

	// Read again when it changes.
	ca.writeCRL(t, ca.crl(t, nil, now.Add(-time.Minute), now.Add(7*24*time.Hour), entry(2, now, 1)))
	if p := ask(2); p.tag(0) != 1 {
		t.Error("the new CRL not read")
	}

	// A file that does not pass keeps the previous CRL, and is read once.
	for name, der := range map[string][]byte{
		"truncated":     ca.crl(t, nil, now.Add(-time.Minute), now.Add(time.Hour))[:50],
		"of another CA": ca.crl(t, other, now.Add(-time.Minute), now.Add(time.Hour)),
		"out of date":   ca.crl(t, nil, now.Add(-2*time.Hour), now.Add(-time.Hour)),
	} {
		before := log.count("the previous one kept")
		ca.writeCRL(t, der)
		for range 2 {
			if p := ask(2); p.status != 0 || p.tag(0) != 1 {
				t.Errorf("%s: the previous CRL not kept", name)
			}
		}
		if n := log.count("the previous one kept") - before; n != 1 {
			t.Errorf("%s: %d warnings for one file", name, n)
		}
	}

	// A CRL whose thisUpdate is still to come is read again.
	ca.writeCRL(t, ca.crl(t, nil, now.Add(time.Minute), now.Add(time.Hour)))
	if p := ask(2); p.tag(0) != 1 {
		t.Error("the previous CRL not kept")
	}
	now = now.Add(2 * time.Minute)
	if p := ask(2); p.status != 0 || p.tag(0) != 0 {
		t.Error("the CRL not read again at its thisUpdate")
	}
	// The response ends with the CRL: in 58 min.
	if p := ask(1); !p.data.Responses[0].NextUpdate.Before(now.Add(time.Hour)) {
		t.Errorf("nextUpdate %v after the one of the CRL", p.data.Responses[0].NextUpdate)
	}
	// After the nextUpdate of the CRL, tryLater.
	now = now.Add(time.Hour)
	if p := ask(1); p.status != statusTryLater {
		t.Errorf("CRL out of date: status %d", p.status)
	}
	// Removed: the previous one stays until its nextUpdate.
	now = now.Add(-time.Hour)
	if err = os.Remove(filepath.Join(dir, "sba-ca.crl")); err != nil {
		t.Fatal(err)
	}
	if p := ask(1); p.status != 0 || !strings.Contains(log.String(), "CRL of sba-ca not readable") {
		t.Errorf("CRL removed: status %d", p.status)
	}
}

func TestLoadAuthority(t *testing.T) {
	dir := t.TempDir()
	ca := newTestCA(t, dir, "sba-ca")
	other := newTestCA(t, t.TempDir(), "other")
	cases := map[string]func(c *caConfig){
		"responder without the EKU": func(c *caConfig) {
			_, c.Responder, c.ResponderKey = ca.issueResponder(t, responderOptions{noEKU: true, file: "no-eku"})
		},
		"responder of another CA": func(c *caConfig) { c.Responder, c.ResponderKey = other.responderFile, other.responderKeyFile },
		"RSA key": func(c *caConfig) {
			_, c.Responder, c.ResponderKey = ca.issueResponder(t, responderOptions{rsa: true, file: "rsa"})
		},
		"key of another responder": func(c *caConfig) { c.ResponderKey = other.responderKeyFile },
		"certificate not of a CA":  func(c *caConfig) { c.Certificate = ca.responderFile },
		"certificate missing":      func(c *caConfig) { c.Certificate = filepath.Join(dir, "missing.pem") },
	}
	for name, change := range cases {
		c := ca.config()
		change(&c)
		if _, err := newResponder(dir, []caConfig{c}, newTestLog().logger); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	log := newTestLog()
	c := ca.config()
	_, c.Responder, c.ResponderKey = ca.issueResponder(t, responderOptions{expired: true, file: "expired"})
	if _, err := newResponder(dir, []caConfig{c}, log.logger); err != nil {
		t.Errorf("expired responder refused: %v", err)
	}
	if !strings.Contains(log.String(), "CA sba-ca: the responder certificate expired at ") {
		t.Errorf("log %s", log)
	}
}

// requestWithSlash is a request of the CA whose base64 has a "/", sent as
// %2F in a GET (RFC 6960 Annex A.1).
func requestWithSlash(t *testing.T, ca *testCA) (int64, []byte) {
	t.Helper()
	for serial := int64(1); serial < 10000; serial++ {
		der := request(t, nil, ca.id256(t, serial))
		if strings.Contains(base64.StdEncoding.EncodeToString(der), "/") {
			return serial, der
		}
	}
	t.Fatal("no request with a / in base64")
	return 0, nil
}

func TestResponderHTTP(t *testing.T) {
	l := newLab(t)
	server := httptest.NewServer(handler(l.dir, l.r, l.log.logger))
	defer server.Close()
	send := func(method, path, contentType string, body io.Reader) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+path, body)
		if err != nil {
			t.Fatal(err)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}
	read := func(resp *http.Response) []byte {
		t.Helper()
		defer resp.Body.Close() //nolint:errcheck
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode == http.StatusOK {
			if resp.Header.Get("Content-Type") != "application/ocsp-response" ||
				resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
				t.Errorf("headers %v", resp.Header)
			}
			for _, h := range []string{"Cache-Control", "Expires", "Last-Modified", "ETag"} {
				if resp.Header.Get(h) != "" {
					t.Errorf("header %s", h)
				}
			}
		}
		return body
	}

	serial, der := requestWithSlash(t, l.sba)
	l.sba.writeCRL(t, l.sba.crl(t, nil, time.Now().Add(-time.Minute), time.Now().Add(time.Hour), entry(serial, time.Now(), 1)))
	encoded := base64.StdEncoding.EncodeToString(der)
	for name, resp := range map[string]*http.Response{
		"POST":               send(http.MethodPost, "/ocsp", "application/ocsp-request", bytes.NewReader(der)),
		"GET with %2F":       send(http.MethodGet, "/ocsp/"+url.PathEscape(encoded), "", nil),
		"GET with a /":       send(http.MethodGet, "/ocsp/"+encoded, "", nil),
		"GET, all %-encoded": send(http.MethodGet, "/ocsp/"+strings.ReplaceAll(url.PathEscape(encoded), "=", "%3D"), "", nil),
	} {
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: HTTP %d", name, resp.StatusCode)
			continue
		}
		got, err := ocsp.ParseResponseForCert(read(resp), &x509.Certificate{SerialNumber: big.NewInt(serial)}, l.sba.cert)
		if err != nil || got.Status != ocsp.Revoked {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !strings.Contains(l.log.String(), "by GET: sba-ca serial "+strconv.FormatInt(serial, 16)+" revoked") {
		t.Errorf("log %s", l.log)
	}

	// The OCSP errors go in HTTP 200.
	for name, resp := range map[string]*http.Response{
		"GET without a request": send(http.MethodGet, "/ocsp", "", nil),
		"GET of an empty one":   send(http.MethodGet, "/ocsp/", "", nil),
		"GET not in base64":     send(http.MethodGet, "/ocsp/not!base64", "", nil),
		"GET not DER":           send(http.MethodGet, "/ocsp/"+base64.StdEncoding.EncodeToString([]byte("not DER")), "", nil),
		"POST not DER":          send(http.MethodPost, "/ocsp", "application/ocsp-request", strings.NewReader("not DER")),
	} {
		if resp.StatusCode != http.StatusOK {
			t.Errorf("%s: HTTP %d", name, resp.StatusCode)
			continue
		}
		if p := parse(t, read(resp)); p.status != statusMalformedRequest {
			t.Errorf("%s: status %d", name, p.status)
		}
	}

	large := bytes.Repeat([]byte{0}, maxRequestSize+1)
	for _, c := range []struct {
		name, method, path, contentType string
		body                            io.Reader
		status                          int
		allow                           string
	}{
		{"PUT", http.MethodPut, "/ocsp", "", nil, http.StatusMethodNotAllowed, "GET, POST"},
		{"HEAD", http.MethodHead, "/ocsp", "", nil, http.StatusMethodNotAllowed, "GET, POST"},
		{"POST with a path", http.MethodPost, "/ocsp/" + encoded, "application/ocsp-request", bytes.NewReader(der), http.StatusMethodNotAllowed, "GET"},
		{"other Content-Type", http.MethodPost, "/ocsp", "application/octet-stream", bytes.NewReader(der), http.StatusUnsupportedMediaType, ""},
		{"no Content-Type", http.MethodPost, "/ocsp", "", bytes.NewReader(der), http.StatusUnsupportedMediaType, ""},
		{"too large", http.MethodPost, "/ocsp", "application/ocsp-request", bytes.NewReader(large), http.StatusRequestEntityTooLarge, ""},
		{"too large, chunked", http.MethodPost, "/ocsp", "application/ocsp-request", io.MultiReader(bytes.NewReader(large)), http.StatusRequestEntityTooLarge, ""},
		{"other path", http.MethodGet, "/ocspx", "", nil, http.StatusNotFound, ""},
		{"the CRL", http.MethodGet, "/sba-ca.crl", "", nil, http.StatusOK, ""},
	} {
		resp := send(c.method, c.path, c.contentType, c.body)
		_ = resp.Body.Close()
		if resp.StatusCode != c.status || resp.Header.Get("Allow") != c.allow {
			t.Errorf("%s: HTTP %d, Allow %q", c.name, resp.StatusCode, resp.Header.Get("Allow"))
		}
	}

	// An invalid percent-encoding: net/http refuses the request line with 400
	// before the handler.
	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(conn, "GET /ocsp/MEIw%zz HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	line := make([]byte, 12)
	if _, err = io.ReadFull(conn, line); err != nil || string(line) != "HTTP/1.1 400" {
		t.Errorf("invalid percent-encoding: %q %v", line, err)
	}
	_ = conn.Close()

	// Without the CAs, /ocsp is not served.
	off := httptest.NewServer(handler(l.dir, nil, l.log.logger))
	defer off.Close()
	var resp *http.Response
	resp, err = http.Post(off.URL+"/ocsp", "application/ocsp-request", bytes.NewReader(der))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Error("/ocsp served without the CAs")
	}
}

func TestReadConfigCAs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crlcfg.yaml")
	base := "configuration:\n  bindingIPv4: 127.0.0.1\n  port: 8030\n  directory: cert/crl\n  cas:\n"
	ca := func(name string) string {
		return "    - name: " + name + "\n      certificate: a.pem\n      responder: b.pem\n      responderKey: b.key\n"
	}
	for text, ok := range map[string]bool{
		ca("sba-ca") + ca("ccf-ca"): true,
		ca("sba-ca") + ca("sba-ca"): false,
		ca("-ca"):                   false,
		ca("../ca"):                 false,
		"    - name: sba-ca\n      certificate: a.pem\n": false,
	} {
		if err := os.WriteFile(path, []byte(base+text), 0o644); err != nil {
			t.Fatal(err)
		}
		cfg, err := readConfig(path)
		if (err == nil) != ok {
			t.Errorf("%q: error %v", text, err)
		}
		if ok && len(cfg.Configuration.Cas) != 2 {
			t.Errorf("%d CAs", len(cfg.Configuration.Cas))
		}
	}
}
