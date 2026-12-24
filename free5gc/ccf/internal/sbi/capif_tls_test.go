package sbi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/capif/APIInvokerManagement"
	"github.com/free5gc/openapi/capif/PublishService"
	"github.com/free5gc/openapi/capif/Security"
	"github.com/free5gc/openapi/models"
)

const (
	testNefId   = "8e73ad07-906c-4952-93ac-cd32bbb076ed"
	testOtherId = "5a6d7127-edf7-4edc-960c-e4105ff023d8"
)

func peerState(t *testing.T, id string) *tls.ConnectionState {
	t.Helper()
	uri, err := url.Parse("urn:uuid:" + id)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{uri}}}}
}

// internalAs serves the internal interface as if a TLS client with the
// certificate of an NF instance were asking.
func (tc *testCCF) internalAs(t *testing.T, state *tls.ConnectionState) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = state
		tc.server.InternalRouter().ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// TestCapif1eStaples: CAPIF-1e sends the OCSP response of its certificate, in
// TLS 1.2 (RFC 6066 cl. 8) and in TLS 1.3 (RFC 8446 cl. 4.4.2.1), with and
// without SNI.
func TestCapif1eStaples(t *testing.T) {
	tc := newTestCCF(t)
	addr := strings.TrimPrefix(tc.external.URL, "https://")
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		for _, sni := range []string{"", "ccf.akma.test"} {
			cfg := &tls.Config{RootCAs: tc.caPool, MaxVersion: version, NextProtos: []string{"h2"}}
			if sni != "" {
				// The name is not in the certificate: checked by the address.
				cfg.ServerName, cfg.InsecureSkipVerify = sni, true
			}
			conn, err := tls.Dial("tcp", addr, cfg)
			if err != nil {
				t.Fatalf("TLS %x, SNI %q: %v", version, sni, err)
			}
			state := conn.ConnectionState()
			_ = conn.Close()
			if state.NegotiatedProtocol != "h2" || state.PeerCertificates[0].Subject.CommonName != "ccf" {
				t.Errorf("TLS %x, SNI %q: protocol %q, certificate %v", version, sni, state.NegotiatedProtocol,
					state.PeerCertificates[0].Subject)
			}
			resp, err := ocsp.ParseResponseForCert(state.OCSPResponse, state.PeerCertificates[0], tc.ctx.CaCertificate())
			if err != nil || resp.Status != ocsp.Good {
				t.Errorf("TLS %x, SNI %q: OCSP response %d octets, %v", version, sni, len(state.OCSPResponse), err)
			}
		}
	}
}

// TestCapifInternalProvider covers the API provider by its certificate on
// CAPIF-3/4 (TS 33.122 cl. 6.6).
func TestCapifInternalProvider(t *testing.T) {
	tc := newTestCCF(t)
	conf := tc.server.Config().Configuration
	conf.Providers[0].NfInstanceId = testNefId
	publish := func(state *tls.ConnectionState) error {
		cfg := PublishService.NewConfiguration()
		cfg.SetBasePath(tc.internalAs(t, state))
		cfg.SetHTTPClient(&http.Client{})
		_, err := PublishService.NewAPIClient(cfg).APFPublishedAPIsCollectionApi.CreateAPFPubAPIs(context.Background(),
			&PublishService.CreateAPFPubAPIsRequest{ApfId: ptr("nef-apf"), ServiceAPIDescription: ptr(akmaAPI())})
		return err
	}
	if err := publish(peerState(t, testNefId)); err != nil {
		t.Fatalf("publication by the NEF: %v", err)
	}
	if code, _ := status(t, publish(peerState(t, testOtherId))); code != http.StatusForbidden {
		t.Fatalf("publication by another NF: %d", code)
	}
	if code, _ := status(t, publish(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{{}}})); code != http.StatusForbidden {
		t.Fatalf("publication with a certificate without an NF instance: %d", code)
	}
}

// TestCapifInvokerInfoOfTheAef covers the items of Obtain_API_Invoker_Info: only
// those of the AEFs of the client.
func TestCapifInvokerInfoOfTheAef(t *testing.T) {
	tc := newTestCCF(t)
	conf := tc.server.Config().Configuration
	conf.Providers[0].NfInstanceId = testNefId
	tc.publish(t)
	inv := tc.onboard(t, "af1-external")
	id := inv.details.ApiInvokerId
	if _, err := tc.securityAPI(&inv.cert).IndividualTrustedAPIInvokerStoreApi.CreateSecIndTrustedAPIInv(context.Background(),
		&Security.CreateSecIndTrustedAPIInvRequest{ApiInvokerId: &id, ServiceSecurity: &models.CapifServiceSecurity{
			NotificationDestination: "https://192.168.16.129/capif/notify",
			SecurityInfo: []models.CapifSecurityInformation{{
				AefId: "nef-aef", PrefSecurityMethods: []models.CapifSecurityMethod{models.CapifSecurityMethod_OAUTH},
			}},
		}}); err != nil {
		t.Fatal(err)
	}
	get := func(state *tls.ConnectionState) (*Security.GetSecIndTrustedAPIInvResponse, error) {
		cfg := Security.NewConfiguration()
		cfg.SetBasePath(tc.internalAs(t, state))
		cfg.SetHTTPClient(&http.Client{})
		return Security.NewAPIClient(cfg).IndividualTrustedAPIInvokerStoreApi.GetSecIndTrustedAPIInv(context.Background(),
			&Security.GetSecIndTrustedAPIInvRequest{ApiInvokerId: &id, AuthenticationInfo: ptr(true)})
	}
	rsp, err := get(peerState(t, testNefId))
	if err != nil || len(rsp.ServiceSecurity.SecurityInfo) != 1 || rsp.ServiceSecurity.SecurityInfo[0].AefId != "nef-aef" {
		t.Fatalf("information for the NEF: %+v, %v", rsp, err)
	}
	_, err = get(peerState(t, testOtherId))
	if code, _ := status(t, err); code != http.StatusForbidden {
		t.Fatalf("information for another NF: %d", code)
	}
	// A provider with other AEFs gets none of the items.
	conf.Providers = append(conf.Providers, conf.Providers[0])
	conf.Providers[1].ApfId, conf.Providers[1].AefIds, conf.Providers[1].NfInstanceId = "other-apf", []string{"other-aef"}, testOtherId
	_, err = get(peerState(t, testOtherId))
	if code, _ := status(t, err); code != http.StatusNotFound {
		t.Fatalf("information for another provider: %d", code)
	}
}

// TestCapifInvokerCertificateServer checks the certificate of the API invoker
// as a server of the notifications of the CCF: id-kp-serverAuth and the host
// of the notification destination of the onboarding, an IP address or a name
// (TS 33.310 cl. 6.1.3a).
func TestCapifInvokerCertificateServer(t *testing.T) {
	tc := newTestCCF(t)
	for _, c := range []struct {
		destination, host string
		ip                bool
	}{
		{"https://192.168.16.129/capif/notify", "192.168.16.129", true},
		{"https://af1.akma.example:8443/capif/notify", "af1.akma.example", false},
	} {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		d := enrolment(publicKeyPEM(t, &key.PublicKey))
		d.NotificationDestination = c.destination
		rsp, err := tc.invokerAPI(nil).OnboardedAPIInvokersCollectionApi.CreateOnboardedAPIInvoker(
			context.WithValue(context.Background(), openapi.ContextAccessToken, tc.credential(t, "af1-external", time.Hour)),
			&APIInvokerManagement.CreateOnboardedAPIInvokerRequest{APIInvokerEnrolmentDetails: d})
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode([]byte(rsp.APIInvokerEnrolmentDetails.OnboardingInformation.ApiInvokerCertificate))
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		checkInvokerCertificate(t, cert)
		if _, err = cert.Verify(x509.VerifyOptions{Roots: tc.caPool, DNSName: c.host,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			t.Fatalf("%s: %v", c.destination, err)
		}
		if c.ip != (len(cert.IPAddresses) == 1 && len(cert.DNSNames) == 0) ||
			!c.ip != (len(cert.DNSNames) == 1 && len(cert.IPAddresses) == 0) {
			t.Fatalf("%s: IP %v, DNS %v", c.destination, cert.IPAddresses, cert.DNSNames)
		}
	}
}

// TestCapifInvokerCertificateCrl checks the CRL distribution point of the
// certificates of the API invokers (TS 33.310 cl. 6.1.3a): one point, not
// critical, with the name by LDAPv3 and then the one by HTTP (TS 33.310
// cl. 6.1a; RFC 5280 cl. 4.2.1.13), each a uniformResourceIdentifier.
func TestCapifInvokerCertificateCrl(t *testing.T) {
	tc := newTestCCF(t)
	inv := tc.onboard(t, "af1-external")
	block, _ := pem.Decode([]byte(inv.details.OnboardingInformation.ApiInvokerCertificate))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cert.CRLDistributionPoints, []string{testCrlLdapUri, testCrlUri}) {
		t.Fatalf("CRL distribution points: %v", cert.CRLDistributionPoints)
	}
	type pointName struct {
		FullName []asn1.RawValue `asn1:"optional,tag:0"`
	}
	type point struct {
		Name pointName `asn1:"optional,tag:0"`
	}
	var found []pkix.Extension
	for _, e := range cert.Extensions {
		if e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 31}) {
			found = append(found, e)
		}
	}
	if len(found) != 1 || found[0].Critical {
		t.Fatalf("CRL distribution point extensions: %v", found)
	}
	var points []point
	if rest, err := asn1.Unmarshal(found[0].Value, &points); err != nil || len(rest) > 0 || len(points) != 1 {
		t.Fatalf("CRL distribution points: %d, %v", len(points), err)
	}
	var names []string
	for _, n := range points[0].Name.FullName {
		if n.Class != asn1.ClassContextSpecific || n.Tag != 6 || n.IsCompound {
			t.Fatalf("name not a URI: %x", n.FullBytes)
		}
		names = append(names, string(n.Bytes))
	}
	if !slices.Equal(names, []string{testCrlLdapUri, testCrlUri}) {
		t.Fatalf("names of the point: %v", names)
	}
	// The DER, as RFC 5280 writes it: the CHOICE of DistributionPointName
	// is tagged explicitly.
	tlv := func(tag byte, parts ...[]byte) []byte {
		body := bytes.Join(parts, nil)
		out := []byte{tag}
		switch {
		case len(body) < 0x80:
			out = append(out, byte(len(body)))
		case len(body) < 0x100:
			out = append(out, 0x81, byte(len(body)))
		default:
			out = append(out, 0x82, byte(len(body)>>8), byte(len(body)))
		}
		return append(out, body...)
	}
	want := tlv(0x30, tlv(0x30, tlv(0xa0, tlv(0xa0,
		tlv(0x86, []byte(testCrlLdapUri)), tlv(0x86, []byte(testCrlUri))))))
	if !bytes.Equal(found[0].Value, want) {
		t.Fatalf("extension %x, not %x", found[0].Value, want)
	}
}
