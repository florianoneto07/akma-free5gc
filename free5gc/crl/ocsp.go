package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The OCSP responder of RFC 6960 for the CAs of the configuration: the
// status comes from the CRL of each CA, read again when its file changes,
// and the response is signed at once by the responder that the CA delegated
// (cl. 4.2.2.2), ECDSA with SHA-384 (TS 33.310 cl. 6.1b). Over HTTP, without
// TLS (TS 33.310 cl. 6.1b and 7.1).

const (
	ocspPath = "/ocsp"
	// maxRequestSize is the largest request.
	maxRequestSize = 16 << 10
	// maxCrlSize is the largest CRL, as at the peers.
	maxCrlSize = 1 << 20
	// responseValidity is the nextUpdate of a response after its
	// thisUpdate, at most the nextUpdate of the CRL.
	responseValidity = time.Hour
)

// OCSPResponseStatus (RFC 6960 cl. 4.2.1).
const (
	statusMalformedRequest = 1
	statusInternalError    = 2
	statusTryLater         = 3
	statusUnauthorized     = 6
)

var statusNames = map[int]string{
	statusMalformedRequest: "malformedRequest", statusInternalError: "internalError",
	statusTryLater: "tryLater", statusUnauthorized: "unauthorized",
}

var (
	oidOCSPBasic       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1}
	oidOCSPNonce       = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}
	oidReasonCode      = asn1.ObjectIdentifier{2, 5, 29, 21}
	oidECDSAWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
)

// certIDHashes are the hashes of the CertID that the responder answers:
// SHA-256 and SHA-384. The others, such as SHA-1, are refused with
// unauthorized (TS 33.310 cl. 6.1b).
var certIDHashes = map[string]crypto.Hash{
	"2.16.840.1.101.3.4.2.1": crypto.SHA256,
	"2.16.840.1.101.3.4.2.2": crypto.SHA384,
}

// hashNames name in the log the hashes that are refused.
var hashNames = map[string]string{
	"1.3.14.3.2.26":          "SHA-1",
	"1.2.840.113549.2.5":     "MD5",
	"1.2.840.113549.2.2":     "MD2",
	"2.16.840.1.101.3.4.2.3": "SHA-512",
}

// The request (RFC 6960 cl. 4.1.1).

type certID struct {
	Raw            asn1.RawContent
	HashAlgorithm  pkix.AlgorithmIdentifier
	IssuerNameHash []byte
	IssuerKeyHash  []byte
	SerialNumber   *big.Int
}

type singleRequest struct {
	ReqCert    certID
	Extensions []pkix.Extension `asn1:"optional,explicit,tag:0"`
}

type tbsRequest struct {
	Version       int           `asn1:"optional,explicit,default:0,tag:0"`
	RequestorName asn1.RawValue `asn1:"optional,explicit,tag:1"`
	RequestList   []singleRequest
	Extensions    []pkix.Extension `asn1:"optional,explicit,tag:2"`
}

type ocspRequest struct {
	TBSRequest        tbsRequest
	OptionalSignature asn1.RawValue `asn1:"optional,explicit,tag:0"`
}

// The response (RFC 6960 cl. 4.2.1).

type singleResponse struct {
	CertID     asn1.RawValue
	CertStatus asn1.RawValue
	ThisUpdate time.Time `asn1:"generalized"`
	NextUpdate time.Time `asn1:"generalized,explicit,tag:0"`
}

type responseData struct {
	ResponderID asn1.RawValue
	ProducedAt  time.Time `asn1:"generalized"`
	Responses   []singleResponse
}

type basicResponse struct {
	TBSResponseData    asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
	Certs              []asn1.RawValue `asn1:"explicit,tag:0"`
}

type responseBytes struct {
	ResponseType asn1.ObjectIdentifier
	Response     []byte
}

type ocspResponse struct {
	ResponseStatus asn1.Enumerated
	ResponseBytes  responseBytes `asn1:"optional,explicit,tag:0"`
}

type revokedInfo struct {
	RevocationTime time.Time `asn1:"generalized"`
}

type revokedInfoWithReason struct {
	RevocationTime time.Time       `asn1:"generalized"`
	Reason         asn1.Enumerated `asn1:"explicit,tag:0"`
}

// caConfig is a CA of the responder.
type caConfig struct {
	Name         string `yaml:"name"`
	Certificate  string `yaml:"certificate"`
	Responder    string `yaml:"responder"`
	ResponderKey string `yaml:"responderKey"`
}

// crlState is a CRL that passed the checks, with its entries by serial number.
type crlState struct {
	list    *x509.RevocationList
	revoked map[string]*x509.RevocationListEntry
}

// authority is a CA that the responder serves.
type authority struct {
	name      string
	cert      *x509.Certificate
	responder *x509.Certificate
	key       *ecdsa.PrivateKey
	crlPath   string
	// hashes are the issuerNameHash and the issuerKeyHash of the CA, by the
	// OID of the hash.
	hashes map[string][2][]byte

	mu      sync.Mutex
	crl     *crlState
	modTime time.Time // of the file at its last reading, good or not
	size    int64
	missing bool // the file was not there at its last reading
}

// responder answers the OCSP requests.
type responder struct {
	cas []*authority
	log *logger
	now func() time.Time
}

func readCertificate(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for {
		var block *pem.Block
		if block, data = pem.Decode(data); block == nil {
			return nil, fmt.Errorf("%s: no certificate", path)
		}
		if block.Type == "CERTIFICATE" {
			return x509.ParseCertificate(block.Bytes)
		}
	}
}

// issuerHashes returns the issuerNameHash and the issuerKeyHash of a CertID of
// the certificates of ca: the hash of its subject, and the one of its
// subjectPublicKey without the tag, the length and the number of unused bits
// (RFC 6960 cl. 4.1.1).
func issuerHashes(ca *x509.Certificate, hash crypto.Hash) ([2][]byte, error) {
	var info struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if rest, err := asn1.Unmarshal(ca.RawSubjectPublicKeyInfo, &info); err != nil || len(rest) > 0 {
		return [2][]byte{}, errors.New("subjectPublicKeyInfo not readable")
	}
	h := hash.New()
	h.Write(ca.RawSubject)
	name := h.Sum(nil)
	h.Reset()
	h.Write(info.PublicKey.RightAlign())
	return [2][]byte{name, h.Sum(nil)}, nil
}

// loadAuthority reads a CA of the configuration and checks it: a CA
// certificate; a responder certificate that it issued, for id-kp-OCSPSigning
// (RFC 6960 cl. 4.2.2.2), with its ECDSA key.
func loadAuthority(dir string, c caConfig) (*authority, error) {
	ca, err := readCertificate(c.Certificate)
	if err != nil {
		return nil, fmt.Errorf("CA %s: %w", c.Name, err)
	}
	if !ca.BasicConstraintsValid || !ca.IsCA {
		return nil, fmt.Errorf("CA %s: %s is not a CA certificate", c.Name, c.Certificate)
	}
	pair, err := tls.LoadX509KeyPair(c.Responder, c.ResponderKey)
	if err != nil {
		return nil, fmt.Errorf("CA %s: responder: %w", c.Name, err)
	}
	responder := pair.Leaf
	if responder == nil {
		if responder, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return nil, fmt.Errorf("CA %s: responder: %w", c.Name, err)
		}
	}
	if !bytes.Equal(responder.RawIssuer, ca.RawSubject) || responder.CheckSignatureFrom(ca) != nil {
		return nil, fmt.Errorf("CA %s: the responder %s is not issued by %s", c.Name, c.Responder, c.Certificate)
	}
	eku := false
	for _, usage := range responder.ExtKeyUsage {
		eku = eku || usage == x509.ExtKeyUsageOCSPSigning
	}
	if !eku {
		return nil, fmt.Errorf("CA %s: the responder %s has no id-kp-OCSPSigning", c.Name, c.Responder)
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("CA %s: the key %s is not an ECDSA key", c.Name, c.ResponderKey)
	}
	a := &authority{
		name: c.Name, cert: ca, responder: responder, key: key,
		crlPath: filepath.Join(dir, c.Name+".crl"), hashes: map[string][2][]byte{},
	}
	for oid, hash := range certIDHashes {
		if a.hashes[oid], err = issuerHashes(ca, hash); err != nil {
			return nil, fmt.Errorf("CA %s: %w", c.Name, err)
		}
	}
	return a, nil
}

// newResponder loads the CAs and reads their CRLs. A CRL that is missing
// is only reported: its CA answers tryLater until it is there.
func newResponder(dir string, cas []caConfig, log *logger) (*responder, error) {
	r := &responder{log: log, now: time.Now}
	for _, c := range cas {
		a, err := loadAuthority(dir, c)
		if err != nil {
			return nil, err
		}
		if time.Now().After(a.responder.NotAfter) {
			log.warnf("CA %s: the responder certificate expired at %s", a.name,
				a.responder.NotAfter.UTC().Format(time.RFC3339))
		}
		r.cas = append(r.cas, a)
	}
	for _, a := range r.cas {
		if a.current(r.now(), log) == nil {
			log.warnf("No valid CRL of %s: tryLater for its certificates until there is one", a.name)
		}
	}
	return r, nil
}

// current returns the CRL of the CA: read again when its file changed (the
// time of modification or the size), the last one that passed the checks,
// within its nextUpdate; nil without one.
func (a *authority) current(now time.Time, log *logger) *crlState {
	a.mu.Lock()
	defer a.mu.Unlock()
	info, err := os.Stat(a.crlPath)
	switch {
	case err != nil:
		if !a.missing {
			a.missing = true
			log.warnf("CRL of %s not readable: %v", a.name, err)
		}
	case a.missing || !info.ModTime().Equal(a.modTime) || info.Size() != a.size:
		a.missing, a.modTime, a.size = false, info.ModTime(), info.Size()
		state, early, loadErr := a.load(now)
		if early {
			// Valid from its thisUpdate on: read again at the next request.
			a.modTime = time.Time{}
		}
		switch {
		case loadErr == nil:
			a.crl = state
			log.infof("CRL of %s loaded: %d revoked, next update %s", a.name, len(state.list.RevokedCertificateEntries),
				state.list.NextUpdate.UTC().Format(time.RFC3339))
		case a.crl != nil:
			log.warnf("CRL of %s not loaded again: %v; the previous one kept", a.name, loadErr)
		default:
			log.warnf("CRL of %s not loaded: %v", a.name, loadErr)
		}
	}
	if a.crl == nil || !now.Before(a.crl.list.NextUpdate) {
		return nil
	}
	return a.crl
}

// load reads the CRL and checks it as the peers do: DER, v2, the issuer and
// the signature of the CA, thisUpdate and nextUpdate (TS 33.310 cl. 6.1a).
// early tells a CRL whose thisUpdate is still to come.
func (a *authority) load(now time.Time) (state *crlState, early bool, err error) {
	der, err := os.ReadFile(a.crlPath)
	if err != nil {
		return nil, false, err
	}
	if len(der) > maxCrlSize {
		return nil, false, fmt.Errorf("larger than %d octets", maxCrlSize)
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, false, err
	}
	if list.Number == nil {
		return nil, false, errors.New("not a v2 CRL")
	}
	if !bytes.Equal(list.RawIssuer, a.cert.RawSubject) {
		return nil, false, errors.New("issued by another CA")
	}
	if err = list.CheckSignatureFrom(a.cert); err != nil {
		return nil, false, err
	}
	if now.Before(list.ThisUpdate) || !now.Before(list.NextUpdate) {
		return nil, now.Before(list.ThisUpdate), fmt.Errorf("out of date: this update %s, next update %s",
			list.ThisUpdate.UTC().Format(time.RFC3339), list.NextUpdate.UTC().Format(time.RFC3339))
	}
	state = &crlState{list: list, revoked: map[string]*x509.RevocationListEntry{}}
	for i := range list.RevokedCertificateEntries {
		entry := &list.RevokedCertificateEntries[i]
		state.revoked[entry.SerialNumber.Text(16)] = entry
	}
	return state, false, nil
}

// find returns the CA of a CertID, by its issuerNameHash and issuerKeyHash;
// nil for an issuer that the responder does not serve.
func (r *responder) find(id *certID) *authority {
	oid := id.HashAlgorithm.Algorithm.String()
	for _, a := range r.cas {
		if h := a.hashes[oid]; bytes.Equal(id.IssuerNameHash, h[0]) && bytes.Equal(id.IssuerKeyHash, h[1]) {
			return a
		}
	}
	return nil
}

// refuse is an error response, without signature (RFC 6960 cl. 2.3).
func (r *responder) refuse(status int, from, method, cause string) []byte {
	r.log.warnf("OCSP request from %s by %s: %s: %s", from, method, statusNames[status], cause)
	der, err := asn1.Marshal(ocspResponse{ResponseStatus: asn1.Enumerated(status)})
	if err != nil {
		// A fixed structure: Marshal does not fail.
		panic(err)
	}
	return der
}

// knownExtension: the nonce, that the responder understands and ignores
// (RFC 6960 cl. 4.4.1).
func knownExtension(ext pkix.Extension) bool {
	return ext.Id.Equal(oidOCSPNonce)
}

// respond answers a request: one SingleResponse per CertID, in the order of
// the request (cl. 4.2.2.3), signed by the responder of the CA of the first
// CertID that it serves; the CertIDs of another CA are unknown, as the
// issuers that it does not serve, which the responder of the first CA of the
// configuration signs alone. The nonce is ignored, and a signature of the
// request is not checked (cl. 4.1.2 and 4.4.1).
func (r *responder) respond(der []byte, from, method string) []byte {
	var req ocspRequest
	if rest, err := asn1.Unmarshal(der, &req); err != nil || len(rest) > 0 {
		return r.refuse(statusMalformedRequest, from, method, "not an OCSPRequest")
	}
	tbs := &req.TBSRequest
	if len(tbs.RequestList) == 0 {
		return r.refuse(statusMalformedRequest, from, method, "no CertID")
	}
	for _, ext := range tbs.Extensions {
		if ext.Critical && !knownExtension(ext) {
			return r.refuse(statusMalformedRequest, from, method, "unknown critical extension "+ext.Id.String())
		}
	}
	for _, single := range tbs.RequestList {
		for _, ext := range single.Extensions {
			if ext.Critical {
				return r.refuse(statusMalformedRequest, from, method,
					"unknown critical extension "+ext.Id.String()+" of a CertID")
			}
		}
	}
	for _, single := range tbs.RequestList {
		oid := single.ReqCert.HashAlgorithm.Algorithm.String()
		if _, ok := certIDHashes[oid]; !ok {
			name, known := hashNames[oid]
			if !known {
				name = oid
			}
			return r.refuse(statusUnauthorized, from, method, "CertID hash "+name)
		}
	}

	now := r.now().UTC().Truncate(time.Second)
	cas := make([]*authority, len(tbs.RequestList))
	var signer *authority
	for i := range tbs.RequestList {
		cas[i] = r.find(&tbs.RequestList[i].ReqCert)
		if signer == nil {
			signer = cas[i]
		}
	}
	var crl *crlState
	if signer != nil {
		if crl = signer.current(now, r.log); crl == nil {
			return r.refuse(statusTryLater, from, method, "no valid CRL of "+signer.name)
		}
	} else {
		signer = r.cas[0]
	}
	nextUpdate := now.Add(responseValidity)
	if crl != nil && crl.list.NextUpdate.Before(nextUpdate) {
		nextUpdate = crl.list.NextUpdate.UTC()
	}

	responses := make([]singleResponse, len(tbs.RequestList))
	for i := range tbs.RequestList {
		id := &tbs.RequestList[i].ReqCert
		status, text := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2}, "unknown"
		if cas[i] == signer && crl != nil {
			status, text = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0}, "good"
			if entry := crl.revoked[id.SerialNumber.Text(16)]; entry != nil {
				revoked, err := revokedStatus(entry)
				if err != nil {
					return r.refuse(statusInternalError, from, method, err.Error())
				}
				status, text = revoked, "revoked"
			}
		}
		responses[i] = singleResponse{
			CertID: asn1.RawValue{FullBytes: id.Raw}, CertStatus: status, ThisUpdate: now, NextUpdate: nextUpdate,
		}
		ca := "unknown issuer"
		if cas[i] != nil {
			ca = cas[i].name
		}
		r.log.infof("OCSP request from %s by %s: %s serial %s %s", from, method, ca, id.SerialNumber.Text(16), text)
	}
	out, err := signer.sign(responses, now)
	if err != nil {
		return r.refuse(statusInternalError, from, method, err.Error())
	}
	return out
}

// revokedStatus is the CertStatus of a CRL entry: the time of the
// revocation and, when the entry has it, its reason (RFC 5280 cl. 5.3.1).
func revokedStatus(entry *x509.RevocationListEntry) (asn1.RawValue, error) {
	var info any = revokedInfo{RevocationTime: entry.RevocationTime.UTC()}
	for _, ext := range entry.Extensions {
		if ext.Id.Equal(oidReasonCode) {
			info = revokedInfoWithReason{RevocationTime: entry.RevocationTime.UTC(), Reason: asn1.Enumerated(entry.ReasonCode)}
		}
	}
	der, err := asn1.MarshalWithParams(info, "tag:1")
	if err != nil {
		return asn1.RawValue{}, err
	}
	return asn1.RawValue{FullBytes: der}, nil
}

// sign makes the basic response: the ResponderID byName, the subject of the
// responder (cl. 4.2.2.3), its certificate in certs, ECDSA with SHA-384, no
// extensions.
func (a *authority) sign(responses []singleResponse, now time.Time) ([]byte, error) {
	tbs, err := asn1.Marshal(responseData{
		ResponderID: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: a.responder.RawSubject},
		ProducedAt:  now,
		Responses:   responses,
	})
	if err != nil {
		return nil, err
	}
	digest := sha512.Sum384(tbs)
	signature, err := a.key.Sign(rand.Reader, digest[:], crypto.SHA384)
	if err != nil {
		return nil, err
	}
	basic, err := asn1.Marshal(basicResponse{
		TBSResponseData:    asn1.RawValue{FullBytes: tbs},
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidECDSAWithSHA384},
		Signature:          asn1.BitString{Bytes: signature, BitLength: 8 * len(signature)},
		Certs:              []asn1.RawValue{{FullBytes: a.responder.Raw}},
	})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(ocspResponse{ResponseBytes: responseBytes{ResponseType: oidOCSPBasic, Response: basic}})
}

// serveHTTP serves /ocsp (RFC 6960 Annex A): POST /ocsp with the request in
// the body, and GET /ocsp/{the request in base64, percent-encoded}. The
// path is read still encoded, for the "/" of base64 that arrives as %2F.
func (r *responder) serveHTTP(w http.ResponseWriter, req *http.Request) {
	path := req.URL.EscapedPath()
	if path == ocspPath {
		switch req.Method {
		case http.MethodPost:
			r.post(w, req)
		case http.MethodGet:
			writeResponse(w, r.refuse(statusMalformedRequest, req.RemoteAddr, "GET", "no request in the path"))
		default:
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
		return
	}
	if req.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	text, err := url.PathUnescape(strings.TrimPrefix(path, ocspPath+"/"))
	if err != nil {
		writeResponse(w, r.refuse(statusMalformedRequest, req.RemoteAddr, "GET", "percent-encoding"))
		return
	}
	der, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		writeResponse(w, r.refuse(statusMalformedRequest, req.RemoteAddr, "GET", "base64"))
		return
	}
	writeResponse(w, r.respond(der, req.RemoteAddr, "GET"))
}

// post reads the request of a POST: application/ocsp-request, at most
// 16 KiB (RFC 6960 Annex A.1).
func (r *responder) post(w http.ResponseWriter, req *http.Request) {
	mediaType, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/ocsp-request" {
		http.Error(w, "not application/ocsp-request", http.StatusUnsupportedMediaType)
		return
	}
	if req.ContentLength > maxRequestSize {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, maxRequestSize+1))
	if err != nil {
		http.Error(w, "request not read", http.StatusBadRequest)
		return
	}
	if len(body) > maxRequestSize {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	writeResponse(w, r.respond(body, req.RemoteAddr, "POST"))
}

// writeResponse sends a response: application/ocsp-response, with its
// Content-Length (RFC 6960 Annex A.2), without the headers of HTTP caching:
// each one is signed at the request.
func writeResponse(w http.ResponseWriter, der []byte) {
	w.Header().Set("Content-Type", "application/ocsp-response")
	w.Header().Set("Content-Length", strconv.Itoa(len(der)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(der)
}
