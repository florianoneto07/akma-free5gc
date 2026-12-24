package sbi

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ccf_context "github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/context"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/oam"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/pkg/factory"
	"github.com/free5gc/openapi/capif/PublishService"
	"github.com/free5gc/openapi/capif/Security"
	"github.com/free5gc/openapi/models"
)

// noticeReceiver is the notification server of an API invoker: HTTPS with
// the certificate of the API invoker, the client certificate of the CCF
// required (TS 33.122 cl. 6.3.1.1).
type noticeReceiver struct {
	srv  *httptest.Server
	mu   sync.Mutex
	got  []models.CapifSecurityNotification
	peer *x509.Certificate
}

func newNoticeReceiver(t *testing.T, tc *testCCF, inv invoker, l net.Listener) *noticeReceiver {
	t.Helper()
	r := &noticeReceiver{}
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var n models.CapifSecurityNotification
		body, _ := io.ReadAll(req.Body)
		if req.URL.Path != "/capif/notify" || json.Unmarshal(body, &n) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.mu.Lock()
		r.got = append(r.got, n)
		r.peer = req.TLS.PeerCertificates[0]
		r.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	_ = r.srv.Listener.Close()
	r.srv.Listener = l
	r.srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{inv.cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    tc.caPool,
	}
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	return r
}

// notices waits for the notifications of the CCF and returns them.
func (r *noticeReceiver) notices(tc *testCCF) []models.CapifSecurityNotification {
	tc.ctx.WaitNotifications()
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]models.CapifSecurityNotification(nil), r.got...)
}

// client returns the client certificate of the last notification.
func (r *noticeReceiver) client() *x509.Certificate {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.peer
}

// onboardListening onboards an API invoker with a notification server.
func (tc *testCCF) onboardListening(t *testing.T) (invoker, *noticeReceiver, string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dest := "https://" + l.Addr().String() + "/capif/notify"
	inv := tc.onboardTo(t, "af1-external", dest)
	return inv, newNoticeReceiver(t, tc, inv, l), dest
}

// securityMethodTo is Obtain_Security_Method with OAUTH at aefIds and the
// notification destination dest.
func (tc *testCCF) securityMethodTo(inv invoker, dest string, aefIds ...string) (
	*Security.CreateSecIndTrustedAPIInvResponse, error,
) {
	id := inv.details.ApiInvokerId
	var items []models.CapifSecurityInformation
	for _, aef := range aefIds {
		items = append(items, models.CapifSecurityInformation{
			AefId: aef, PrefSecurityMethods: []models.CapifSecurityMethod{models.CapifSecurityMethod_OAUTH},
		})
	}
	return tc.securityAPI(&inv.cert).IndividualTrustedAPIInvokerStoreApi.CreateSecIndTrustedAPIInv(
		context.Background(), &Security.CreateSecIndTrustedAPIInvRequest{
			ApiInvokerId:    &id,
			ServiceSecurity: &models.CapifServiceSecurity{SecurityInfo: items, NotificationDestination: dest},
		})
}

// tokenFor asks an access token for inv, with scope when not empty.
func (tc *testCCF) tokenFor(inv invoker, scope string) (*Security.GetOAuthIndAPIInvResponse, error) {
	return tc.token(inv, &inv.cert, models.CapifAccessTokenReq{
		GrantType: "client_credentials", ClientId: inv.details.ApiInvokerId,
		ClientSecret: inv.details.OnboardingInformation.OnboardingSecret, Scope: scope,
	}, context.Background())
}

// securityInfo is Obtain_API_Invoker_Info for the NEF.
func (tc *testCCF) securityInfo(t *testing.T, id string) error {
	t.Helper()
	cfg := Security.NewConfiguration()
	cfg.SetBasePath(tc.internalAs(t, peerState(t, testNefId)))
	cfg.SetHTTPClient(&http.Client{})
	_, err := Security.NewAPIClient(cfg).IndividualTrustedAPIInvokerStoreApi.GetSecIndTrustedAPIInv(
		context.Background(), &Security.GetSecIndTrustedAPIInvRequest{ApiInvokerId: &id})
	return err
}

func securityNotification(id, aefId, cause string, apiIds ...string) string {
	b, _ := json.Marshal(models.CapifSecurityNotification{
		ApiInvokerId: id, AefId: aefId, ApiIds: apiIds, Cause: models.CapifCause(cause),
	})
	return string(b)
}

// checkRevokedToken checks the access token of an API invoker revoked for
// 3gpp-akma at nef-aef: with the scope and without it, invalid_scope
// (TS 29.222 cl. 5.6.2.5.2).
func (tc *testCCF) checkRevokedToken(t *testing.T, inv invoker) {
	t.Helper()
	for _, scope := range []string{"3gpp#nef-aef:3gpp-akma", ""} {
		_, err := tc.tokenFor(inv, scope)
		if code, e := tokenErr(t, err); code != http.StatusBadRequest || e != "invalid_scope" {
			t.Fatalf("token with scope %q after the revocation: %d %s", scope, code, e)
		}
	}
}

// TestRevokeForAPIs covers Revoke_Authorization by the AEF for some APIs, the
// delete custom operation (TS 29.222 cl. 5.6.2.5.2 and 8.5.2.3.4.3;
// TS 23.222 cl. 8.23.3): the refusals, the notification to the API invoker
// (cl. 8.5.3.2), the event, the security context and the token after it.
func TestRevokeForAPIs(t *testing.T) {
	logs := captureLog(t)
	tc := newTestCCF(t)
	tc.withCapif5()
	api := tc.publish(t)
	inv, r, dest := tc.onboardListening(t)
	id := inv.details.ApiInvokerId
	ev := newEventReceiver(t, nil, nil)
	ev.trust(tc, ccf_context.SubscriberApiManagement)
	mgmt := tc.capif5As(t, peerState(t, testMgmtId))
	if _, err := subscribe(mgmt, &http.Client{}, "nef-mgmt", newSubscription(ev.url("/mgmt"), "4", evRevoked)); err != nil {
		t.Fatal(err)
	}
	if _, err := tc.securityMethodTo(inv, dest, "nef-aef"); err != nil {
		t.Fatal(err)
	}
	if _, err := tc.tokenFor(inv, ""); err != nil {
		t.Fatalf("token before the revocation: %v", err)
	}

	nef := tc.internalAs(t, peerState(t, testNefId))
	path := "/capif-security/v1/trustedInvokers/" + id + "/delete"
	body := securityNotification(id, "nef-aef", "OVERLIMIT_USAGE", api.ApiId)
	for _, x := range []struct {
		name, base, path, body string
		status                 int
		cause                  string
	}{
		{"no client certificate", tc.internalAs(t, nil), path, body, 403, ""},
		{"another NF", tc.internalAs(t, peerState(t, testOtherId)), path, body, 403, ""},
		{"unknown API invoker", nef, "/capif-security/v1/trustedInvokers/unknown/delete",
			securityNotification("unknown", "", "OVERLIMIT_USAGE", api.ApiId), 404, ""},
		{"another API invoker in the body", nef, path, securityNotification("other", "", "OVERLIMIT_USAGE", api.ApiId),
			400, "MANDATORY_IE_INCORRECT"},
		{"no API", nef, path, securityNotification(id, "", "OVERLIMIT_USAGE"), 400, "MANDATORY_IE_MISSING"},
		{"no cause", nef, path, securityNotification(id, "", "", api.ApiId), 400, "MANDATORY_IE_MISSING"},
		{"AEF of another provider", nef, path, securityNotification(id, "other-aef", "OVERLIMIT_USAGE", api.ApiId),
			403, ""},
		{"API not published", nef, path, securityNotification(id, "", "OVERLIMIT_USAGE", "unknown"), 403, ""},
		{"not JSON", nef, path, "{", 400, "INVALID_MSG_FORMAT"},
	} {
		code, rsp := send(t, &http.Client{}, http.MethodPost, x.base+x.path, "application/json", x.body)
		if code != x.status || problemOf(t, rsp).Cause != x.cause {
			t.Errorf("%s: %d %s", x.name, code, rsp)
		}
	}
	if n := r.notices(tc); len(n) != 0 {
		t.Fatalf("notifications after the refusals: %+v", n)
	}
	logs.expect(t, "Revocation of API invoker \""+id+"\" refused: 403, the client certificate of an API provider is required",
		"Revocation of API invoker \""+id+"\" refused: 400, MANDATORY_IE_MISSING, /apiIds: missing")

	// Without aefId: the AEF of the client.
	code, rsp := send(t, &http.Client{}, http.MethodPost, nef+path, "application/json",
		securityNotification(id, "", "OVERLIMIT_USAGE", api.ApiId))
	if code != http.StatusNoContent || len(rsp) != 0 {
		t.Fatalf("revocation: %d %s", code, rsp)
	}
	n := r.notices(tc)
	if len(n) != 1 || n[0].ApiInvokerId != id || n[0].AefId != "nef-aef" || len(n[0].ApiIds) != 1 ||
		n[0].ApiIds[0] != api.ApiId || n[0].Cause != models.CapifCause_OVERLIMIT_USAGE {
		t.Fatalf("notification: %+v", n)
	}
	if peer := r.client(); peer == nil || peer.Subject.CommonName != "ccf" {
		t.Fatalf("client certificate of the CCF: %v", peer)
	}
	ev.wait(t, "/mgmt", 1)
	ev.check(t, "/mgmt", "API_INVOKER_AUTHORIZATION_REVOKED "+id)
	logs.expect(t, "Authorization of API invoker "+id+" revoked for "+api.ApiId+
		" at the request of AEF nef-aef, cause OVERLIMIT_USAGE",
		"API invoker "+id+" notified of the revocation: 204")

	// The only item had every API revoked: the security context is gone.
	if code, _ := status(t, tc.securityInfo(t, id)); code != http.StatusNotFound {
		t.Fatalf("security information after the revocation: %d", code)
	}
	// Obtain_Security_Method again: the item without a security method.
	sec, err := tc.securityMethodTo(inv, dest, "nef-aef")
	if err != nil || len(sec.ServiceSecurity.SecurityInfo) != 1 || sec.ServiceSecurity.SecurityInfo[0].SelSecurityMethod != "" {
		t.Fatalf("security method after the revocation: %+v %v", sec, err)
	}
	logs.expect(t, "No security method for API invoker "+id+" at AEF nef-aef: its authorization is revoked")
	tc.checkRevokedToken(t, inv)

	// The revoked API invokers in the immediate report.
	if _, err := subscribe(mgmt, &http.Client{}, "nef-mgmt", &models.CapifEventSubscription{
		Events: []models.CapifEvent{evRevoked}, NotificationDestination: ev.url("/imm"), SupportedFeatures: "4",
		EventReq: &models.ReportingInformation{ImmRep: true},
	}); err != nil {
		t.Fatal(err)
	}
	ev.wait(t, "/imm", 1)
	ev.check(t, "/imm", "API_INVOKER_AUTHORIZATION_REVOKED "+id)

	// The revocation lasts until the offboarding.
	tc.offboard(t, inv)
	if tc.ctx.RevokedAt(id, "nef-aef", "3gpp-akma") {
		t.Fatal("revocation kept after the offboarding")
	}
}

// TestRevokeAll covers Revoke_Authorization by the AEF for every API, the
// DELETE of the resource (TS 29.222 cl. 5.6.2.5.2 and 8.5.2.3.3.2): only the
// APIs of the provider of the client are revoked, and the item of another
// provider goes with the resource.
func TestRevokeAll(t *testing.T) {
	logs := captureLog(t)
	tc := newTestCCF(t)
	tc.withCapif5()
	conf := tc.server.Config().Configuration
	conf.Providers = append(conf.Providers, factory.Provider{
		Name: "other", ApfId: "other-apf", AefIds: []string{"other-aef"}, NfInstanceId: testOtherId,
	})
	api := tc.publish(t)
	other := akmaAPI()
	other.AefProfiles[0].AefId = "other-aef"
	if _, err := tc.publishAPI().APFPublishedAPIsCollectionApi.CreateAPFPubAPIs(context.Background(),
		&PublishService.CreateAPFPubAPIsRequest{ApfId: ptr("other-apf"), ServiceAPIDescription: &other}); err != nil {
		t.Fatal(err)
	}
	inv, r, dest := tc.onboardListening(t)
	id := inv.details.ApiInvokerId
	if _, err := tc.securityMethodTo(inv, dest, "nef-aef", "other-aef"); err != nil {
		t.Fatal(err)
	}

	del := func(base, id string) (int, []byte) {
		return send(t, &http.Client{}, http.MethodDelete, base+"/capif-security/v1/trustedInvokers/"+id, "", "")
	}
	nef := tc.internalAs(t, peerState(t, testNefId))
	if code, _ := del(tc.internalAs(t, nil), id); code != http.StatusForbidden {
		t.Fatalf("without a client certificate: %d", code)
	}
	if code, _ := del(nef, "unknown"); code != http.StatusNotFound {
		t.Fatalf("unknown API invoker: %d", code)
	}
	if code, rsp := del(nef, id); code != http.StatusNoContent || len(rsp) != 0 {
		t.Fatalf("DELETE: %d %s", code, rsp)
	}
	n := r.notices(tc)
	if len(n) != 1 || n[0].AefId != "nef-aef" || len(n[0].ApiIds) != 1 || n[0].ApiIds[0] != api.ApiId ||
		n[0].Cause != models.CapifCause_UNEXPECTED_REASON {
		t.Fatalf("notification: %+v", n)
	}
	logs.expect(t, "Authorization of API invoker "+id+" revoked for "+api.ApiId+
		" at the request of AEF nef-aef, cause UNEXPECTED_REASON",
		"Security context of API invoker "+id+" deleted at the request of API provider nef")
	if code, _ := status(t, tc.securityInfo(t, id)); code != http.StatusNotFound {
		t.Fatalf("security information after the DELETE: %d", code)
	}
	if tc.ctx.RevokedAt(id, "other-aef", "3gpp-akma") {
		t.Fatal("API of another provider revoked")
	}
	// The API invoker obtains the item of the other provider again.
	sec, err := tc.securityMethodTo(inv, dest, "nef-aef", "other-aef")
	if err != nil || sec.ServiceSecurity.SecurityInfo[0].SelSecurityMethod != "" ||
		sec.ServiceSecurity.SecurityInfo[1].SelSecurityMethod != models.CapifSecurityMethod_OAUTH {
		t.Fatalf("security method after the DELETE: %+v %v", sec, err)
	}
	tok, err := tc.tokenFor(inv, "")
	if err != nil || tok.AccessTokenRsp.Scope != "3gpp#other-aef:3gpp-akma" {
		t.Fatalf("token after the DELETE: %+v %v", tok, err)
	}

	// Again: the security context goes again, with a notification; then,
	// without a security context, there is no notification.
	for i := range 2 {
		if code, _ := del(nef, id); code != http.StatusNoContent {
			t.Fatalf("DELETE %d: %d", i+2, code)
		}
	}
	logs.expect(t, "Revocation not notified to API invoker "+id+": no security method")
	if n := r.notices(tc); len(n) != 2 {
		t.Fatalf("notifications: %+v", n)
	}
}

// fakeAef is an API exposing function that records Revoke_Authorization
// (TS 29.222 cl. 9.1.2A.3) and answers with status.
type fakeAef struct {
	srv    *httptest.Server
	mu     sync.Mutex
	got    []models.CapifRevokeAuthorizationReq
	status int
}

func newFakeAef(t *testing.T, tc *testCCF) *fakeAef {
	t.Helper()
	a := &fakeAef{status: http.StatusOK}
	a.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var r models.CapifRevokeAuthorizationReq
		body, _ := io.ReadAll(req.Body)
		if req.URL.Path != "/aef-security/v1/revoke-authorization" || req.Method != http.MethodPost ||
			req.ProtoMajor != 1 || json.Unmarshal(body, &r) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		a.mu.Lock()
		a.got = append(a.got, r)
		status := a.status
		a.mu.Unlock()
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"supportedFeatures":"0"}`))
	}))
	t.Cleanup(a.srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(a.srv.Certificate())
	tc.ctx.SetNotificationTLS(ccf_context.SubscriberAef, &tls.Config{RootCAs: pool})
	return a
}

// publishAt publishes 3gpp-akma with its interface at the fake AEF.
func (a *fakeAef) publishAt(t *testing.T, tc *testCCF) models.CapifServiceApiDescription {
	t.Helper()
	u, _ := url.Parse(a.srv.URL)
	port, _ := strconv.Atoi(u.Port())
	d := akmaAPI()
	d.AefProfiles[0].InterfaceDescriptions[0].Ipv4Addr = u.Hostname()
	d.AefProfiles[0].InterfaceDescriptions[0].Port = int32(port)
	rsp, err := tc.publishAPI().APFPublishedAPIsCollectionApi.CreateAPFPubAPIs(context.Background(),
		&PublishService.CreateAPFPubAPIsRequest{ApfId: ptr("nef-apf"), ServiceAPIDescription: &d})
	if err != nil {
		t.Fatal(err)
	}
	return rsp.ServiceAPIDescription
}

func (a *fakeAef) requests() []models.CapifRevokeAuthorizationReq {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]models.CapifRevokeAuthorizationReq(nil), a.got...)
}

// TestRevokeByOam covers the revocation decided by the CCF (TS 23.222
// cl. 8.23.4) through POST /ccf-oam/v1/revocations on CAPIF-5:
// Revoke_Authorization at the AEF (TS 29.222 cl. 6.2.2.3), the revocation
// even when the AEF does not answer 200, and the refusals.
func TestRevokeByOam(t *testing.T) {
	logs := captureLog(t)
	tc := newTestCCF(t)
	tc.withCapif5()
	aef := newFakeAef(t, tc)
	api := aef.publishAt(t, tc)
	mgmt := tc.capif5As(t, peerState(t, testMgmtId))
	revoke := func(base, body string) (int, []byte) {
		return send(t, &http.Client{}, http.MethodPost, base+"/ccf-oam/v1/revocations", "application/json", body)
	}
	result := func(body []byte) oam.RevocationResult {
		var res oam.RevocationResult
		if err := json.Unmarshal(body, &res); err != nil {
			t.Fatalf("answer: %s", body)
		}
		return res
	}

	inv, r, dest := tc.onboardListening(t)
	id := inv.details.ApiInvokerId
	if _, err := tc.securityMethodTo(inv, dest, "nef-aef"); err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		name, base, body string
		status           int
		cause            string
	}{
		{"no client certificate", tc.capif5As(t, nil), `{"apiInvokerId":"` + id + `"}`, 403, ""},
		{"the NEF", tc.capif5As(t, peerState(t, testNefId)), `{"apiInvokerId":"` + id + `"}`, 403, ""},
		{"no API invoker", mgmt, `{}`, 400, "MANDATORY_IE_MISSING"},
		{"empty API names", mgmt, `{"apiInvokerId":"` + id + `","apiNames":[]}`, 400, "OPTIONAL_IE_INCORRECT"},
		{"unknown API invoker", mgmt, `{"apiInvokerId":"unknown"}`, 404, ""},
		{"API of no provider", mgmt, `{"apiInvokerId":"` + id + `","apiNames":["3gpp-other"]}`, 403, ""},
	} {
		code, rsp := revoke(x.base, x.body)
		if code != x.status || problemOf(t, rsp).Cause != x.cause {
			t.Errorf("%s: %d %s", x.name, code, rsp)
		}
	}
	if len(aef.requests()) != 0 {
		t.Fatalf("requests to the AEF after the refusals: %+v", aef.requests())
	}

	code, rsp := revoke(mgmt, `{"apiInvokerId":"`+id+`"}`)
	if res := result(rsp); code != http.StatusOK || res.ApiInvokerId != id ||
		len(res.Aefs) != 1 || res.Aefs[0] != (oam.AefAnswer{AefId: "nef-aef", Status: 200}) {
		t.Fatalf("revocation by OAM: %d %s", code, rsp)
	}
	req := aef.requests()
	if len(req) != 1 || req[0].SupportedFeatures != "0" || req[0].RevokeInfo == nil ||
		req[0].RevokeInfo.ApiInvokerId != id || req[0].RevokeInfo.AefId != "nef-aef" ||
		len(req[0].RevokeInfo.ApiIds) != 1 || req[0].RevokeInfo.ApiIds[0] != api.ApiId ||
		req[0].RevokeInfo.Cause != models.CapifCause_UNEXPECTED_REASON {
		t.Fatalf("Revoke_Authorization at the AEF: %+v", req)
	}
	n := r.notices(tc)
	if len(n) != 1 || n[0].Cause != models.CapifCause_UNEXPECTED_REASON || n[0].AefId != "nef-aef" {
		t.Fatalf("notification: %+v", n)
	}
	logs.expect(t, "Authorization of API invoker "+id+" revoked for "+api.ApiId+" by OAM: AEF nef-aef answered 200",
		"API invoker "+id+" notified of the revocation: 204")
	tc.checkRevokedToken(t, inv)

	// The AEF refuses: the CCF revokes all the same (step 5).
	aef.mu.Lock()
	aef.status = http.StatusInternalServerError
	aef.mu.Unlock()
	inv2, _, dest2 := tc.onboardListening(t)
	if _, err := tc.securityMethodTo(inv2, dest2, "nef-aef"); err != nil {
		t.Fatal(err)
	}
	code, rsp = revoke(mgmt, `{"apiInvokerId":"`+inv2.details.ApiInvokerId+`","apiNames":["3gpp-akma"]}`)
	if res := result(rsp); code != http.StatusOK || len(res.Aefs) != 1 ||
		res.Aefs[0] != (oam.AefAnswer{AefId: "nef-aef", Status: 500}) {
		t.Fatalf("revocation with the AEF refusing: %d %s", code, rsp)
	}
	tc.checkRevokedToken(t, inv2)

	// The AEF does not answer.
	aef.srv.Close()
	inv3, _, dest3 := tc.onboardListening(t)
	if _, err := tc.securityMethodTo(inv3, dest3, "nef-aef"); err != nil {
		t.Fatal(err)
	}
	code, rsp = revoke(mgmt, `{"apiInvokerId":"`+inv3.details.ApiInvokerId+`"}`)
	if res := result(rsp); code != http.StatusOK || len(res.Aefs) != 1 || res.Aefs[0].Status != 0 ||
		res.Aefs[0].Error == "" {
		t.Fatalf("revocation with the AEF down: %d %s", code, rsp)
	}
	tc.checkRevokedToken(t, inv3)
}

// TestObtainSecurityMethodDestination covers the notification destination of
// Obtain_Security_Method: an https URI with a host of the certificate of the
// API invoker.
func TestObtainSecurityMethodDestination(t *testing.T) {
	tc := newTestCCF(t)
	tc.publish(t)
	inv := tc.onboard(t, "af1-external")
	for _, dest := range []string{"http://192.168.16.129/capif/notify", "https://192.0.2.1/capif/notify"} {
		_, err := tc.securityMethodTo(inv, dest, "nef-aef")
		code, apiErr := status(t, err)
		pd := problem(t, apiErr)
		if code != http.StatusBadRequest || pd.Cause != "MANDATORY_IE_INCORRECT" || len(pd.InvalidParams) != 1 ||
			pd.InvalidParams[0].Param != "/notificationDestination" {
			t.Fatalf("%s: %d %+v", dest, code, pd)
		}
	}
	if _, err := tc.securityMethodTo(inv, "https://192.168.16.129:8096/capif/notify", "nef-aef"); err != nil {
		t.Fatalf("destination of the certificate: %v", err)
	}
}

// TestRevokeCommand runs the client of "ccf revoke" against CAPIF-5 over TLS:
// the name of the internal interface in the SNI, the address of capif5 and the
// client certificate of the API management function (TS 33.122 cl. 6.6). The
// client checks the revocation of the CCF: a server with the TLS feature
// status_request and without a good OCSP response is refused (RFC 7633
// cl. 4.3.3), as one revoked by its response.
func TestRevokeCommand(t *testing.T) {
	tc := newTestCCF(t)
	tc.withCapif5()
	tc.publish(t)
	dir := t.TempDir()

	// The CA of the operator, the certificate of the CCF and the one of the
	// API management function.
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "operator CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	writePEM(t, filepath.Join(dir, "ca.pem"), "CERTIFICATE", caDER)
	// Its CRL, without entries.
	crlDER, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: time.Now().Add(-time.Minute), NextUpdate: time.Now().Add(time.Hour),
	}, ca, caKey)
	if err != nil {
		t.Fatal(err)
	}
	crlServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/pkix-crl")
		_, _ = w.Write(crlDER)
	}))
	t.Cleanup(crlServer.Close)
	issue := func(serial int64, tmpl *x509.Certificate) tls.Certificate {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl.SerialNumber, tmpl.NotBefore, tmpl.NotAfter = big.NewInt(serial), time.Now().Add(-time.Hour),
			time.Now().Add(time.Hour)
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	server := issue(2, &x509.Certificate{
		DNSNames: []string{"ccf.akma.test"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		CRLDistributionPoints: []string{crlServer.URL + "/ca.crl"},
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 24}, Value: []byte{0x30, 0x03, 0x02, 0x01, 0x05}},
		},
	})
	var staple atomic.Pointer[[]byte]
	none := []byte(nil)
	staple.Store(&none)
	uri, _ := url.Parse("urn:uuid:" + testMgmtId)
	client := issue(3, &x509.Certificate{
		URIs: []*url.URL{uri}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	writePEM(t, filepath.Join(dir, "mgmt.pem"), "CERTIFICATE", client.Certificate[0])
	keyDER, _ := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
	writePEM(t, filepath.Join(dir, "mgmt.key"), "PRIVATE KEY", keyDER)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	var (
		sniMu sync.Mutex
		sni   string
	)
	srv := httptest.NewUnstartedServer(tc.server.Capif5Router())
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		// The OAM client sends the name: crypto/tls calls GetCertificate.
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			c := server
			c.OCSPStaple = *staple.Load()
			return &c, nil
		},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sniMu.Lock()
			defer sniMu.Unlock()
			sni = hello.ServerName
			return nil, nil
		},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	cfg := tc.server.Config()
	conf := cfg.Configuration
	conf.Capif5 = &factory.Listener{BindingIPv4: u.Hostname(), Port: port}
	conf.Internal.Certificate, conf.Internal.Ca = "set", filepath.Join(dir, "ca.pem")
	serverCert, err := x509.ParseCertificate(server.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, refusal := range []struct {
		staple []byte
		cause  string
	}{
		{nil, "no good OCSP response from a server with the TLS feature status_request"},
		{ocspResponse(t, ca, caKey, serverCert.SerialNumber, crypto.SHA256, true), "revoked by OCSP response"},
	} {
		staple.Store(&refusal.staple)
		c, err := oam.NewClient(cfg, filepath.Join(dir, "mgmt.pem"), filepath.Join(dir, "mgmt.key"), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = c.Revoke(context.Background(), oam.Revocation{ApiInvokerId: "unknown"}); err == nil ||
			!strings.Contains(err.Error(), refusal.cause) {
			t.Fatalf("CCF with a staple of %d octets: %v", len(refusal.staple), err)
		}
	}
	good := ocspResponse(t, ca, caKey, serverCert.SerialNumber, crypto.SHA256, false)
	staple.Store(&good)
	c, err := oam.NewClient(cfg, filepath.Join(dir, "mgmt.pem"), filepath.Join(dir, "mgmt.key"), nil)
	if err != nil {
		t.Fatal(err)
	}
	code, body, err := c.Revoke(context.Background(), oam.Revocation{ApiInvokerId: "unknown"})
	sniMu.Lock()
	name := sni
	sniMu.Unlock()
	if err != nil || code != http.StatusNotFound || name != "ccf.akma.test" {
		t.Fatalf("unknown API invoker: %d %s %v, SNI %q", code, body, err, name)
	}
	inv := tc.onboard(t, "af1-external")
	code, body, err = c.Revoke(context.Background(), oam.Revocation{ApiInvokerId: inv.details.ApiInvokerId,
		ApiNames: []string{"3gpp-akma"}})
	if err != nil || code != http.StatusOK {
		t.Fatalf("revocation: %d %s %v", code, body, err)
	}
	if !tc.ctx.RevokedAt(inv.details.ApiInvokerId, "nef-aef", "3gpp-akma") {
		t.Fatal("not revoked")
	}
}
