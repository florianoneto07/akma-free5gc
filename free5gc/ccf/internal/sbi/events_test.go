package sbi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/ocsp"

	ccf_context "github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/context"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/logger"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/pkg/factory"
	"github.com/free5gc/openapi"
	"github.com/free5gc/openapi/capif/APIInvokerManagement"
	"github.com/free5gc/openapi/capif/Events"
	"github.com/free5gc/openapi/capif/PublishService"
	"github.com/free5gc/openapi/models"
)

const (
	testMgmtId = "3f9c1a52-7d4e-4b8a-9c61-2e5f8a7b9d04"

	evOnboarded   = models.CapifEvent_API_INVOKER_ONBOARDED
	evOffboarded  = models.CapifEvent_API_INVOKER_OFFBOARDED
	evRevoked     = models.CapifEvent_API_INVOKER_AUTHORIZATION_REVOKED
	evAvailable   = models.CapifEvent_SERVICE_API_AVAILABLE
	evUnavailable = models.CapifEvent_SERVICE_API_UNAVAILABLE
)

// logBuffer takes the log: the log of a request is written after its
// answer, so the test reads it under the lock of the writer.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// captureLog sends the log of the test to a logBuffer.
func captureLog(t *testing.T) *logBuffer {
	t.Helper()
	logs := &logBuffer{}
	logger.Log.SetOutput(logs)
	t.Cleanup(func() { logger.Log.SetOutput(io.Discard) })
	return logs
}

// expect waits for each line in the log.
func (b *logBuffer) expect(t *testing.T, lines ...string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for _, line := range lines {
		for !strings.Contains(b.String(), line) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if !strings.Contains(b.String(), line) {
			t.Errorf("no %q in the log", line)
		}
	}
}

// withCapif5 gives the test CCF CAPIF-5 and the API management function of
// the NEF, and the NF instance of the NEF.
func (tc *testCCF) withCapif5() {
	conf := tc.server.Config().Configuration
	conf.Internal.Fqdn = "ccf.akma.test"
	conf.Capif5 = &factory.Listener{BindingIPv4: "127.0.0.1", Port: 8022}
	conf.Providers[0].NfInstanceId = testNefId
	conf.Providers[0].ApiManagement = &factory.ApiManagement{Id: "nef-mgmt", NfInstanceId: testMgmtId}
}

// capif5As serves CAPIF-5 as if a TLS client with the certificate of an NF
// instance were asking; nil is a client without TLS.
func (tc *testCCF) capif5As(t *testing.T, state *tls.ConnectionState) string {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = state
		tc.server.Capif5Router().ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// onboardTo onboards an API invoker with a notification destination.
func (tc *testCCF) onboardTo(t *testing.T, profile, destination string) invoker {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	d := enrolment(publicKeyPEM(t, &key.PublicKey))
	d.NotificationDestination = destination
	ctx := context.WithValue(context.Background(), openapi.ContextAccessToken, tc.credential(t, profile, time.Hour))
	rsp, err := tc.invokerAPI(nil).OnboardedAPIInvokersCollectionApi.CreateOnboardedAPIInvoker(ctx,
		&APIInvokerManagement.CreateOnboardedAPIInvokerRequest{APIInvokerEnrolmentDetails: d})
	if err != nil {
		t.Fatalf("onboard: %v", err)
	}
	block, _ := pem.Decode([]byte(rsp.APIInvokerEnrolmentDetails.OnboardingInformation.ApiInvokerCertificate))
	return invoker{details: rsp.APIInvokerEnrolmentDetails,
		cert: tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key}}
}

func (tc *testCCF) offboard(t *testing.T, inv invoker) {
	t.Helper()
	id := inv.details.ApiInvokerId
	if _, err := tc.invokerAPI(&inv.cert).IndividualOnboardedAPIInvokerDocumentApi.DeleteIndOnboardedAPIInvoker(
		context.Background(), &APIInvokerManagement.DeleteIndOnboardedAPIInvokerRequest{OnboardingId: &id}); err != nil {
		t.Fatalf("offboard: %v", err)
	}
}

func eventsClient(base string, client *http.Client) *Events.APIClient {
	cfg := Events.NewConfiguration()
	cfg.SetBasePath(base)
	cfg.SetHTTPClient(client)
	return Events.NewAPIClient(cfg)
}

func subscribe(base string, client *http.Client, subscriberId string, sub *models.CapifEventSubscription) (
	*Events.CreateEventSubscResponse, error,
) {
	return eventsClient(base, client).CAPIFEventsSubscriptionsCollectionApi.CreateEventSubsc(context.Background(),
		&Events.CreateEventSubscRequest{SubscriberId: &subscriberId, EventSubscription: sub})
}

func newSubscription(destination, features string, events ...models.CapifEvent) *models.CapifEventSubscription {
	return &models.CapifEventSubscription{
		Events: events, NotificationDestination: destination, SupportedFeatures: features,
	}
}

// eventReceiver is a fake event subscriber: an HTTPS server that records the
// notifications by path, with the client certificate of the CCF.
type eventReceiver struct {
	srv     *httptest.Server
	mu      sync.Mutex
	got     map[string][]models.CapifEventNotification
	peers   map[string]*x509.Certificate
	staples map[string][]byte // the OCSP response of the client certificate
}

// newEventReceiver starts the server, with the TLS configuration and the
// listener given, or those of httptest.
func newEventReceiver(t *testing.T, cfg *tls.Config, l net.Listener) *eventReceiver {
	t.Helper()
	r := &eventReceiver{
		got: map[string][]models.CapifEventNotification{}, peers: map[string]*x509.Certificate{},
		staples: map[string][]byte{},
	}
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var note models.CapifEventNotification
		body, _ := io.ReadAll(req.Body)
		if err := json.Unmarshal(body, &note); err != nil || req.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.mu.Lock()
		r.got[req.URL.Path] = append(r.got[req.URL.Path], note)
		if req.TLS != nil && len(req.TLS.PeerCertificates) > 0 {
			r.peers[req.URL.Path] = req.TLS.PeerCertificates[0]
			r.staples[req.URL.Path] = req.TLS.OCSPResponse
		}
		r.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	if l != nil {
		_ = r.srv.Listener.Close()
		r.srv.Listener = l
	}
	r.srv.TLS = cfg
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	return r
}

// trust makes the CCF trust the server of the receiver in the notifications
// to the kinds of subscriber.
func (r *eventReceiver) trust(tc *testCCF, kinds ...ccf_context.SubscriberKind) {
	pool := x509.NewCertPool()
	pool.AddCert(r.srv.Certificate())
	for _, kind := range kinds {
		tc.ctx.SetNotificationTLS(kind, &tls.Config{RootCAs: pool})
	}
}

func (r *eventReceiver) url(path string) string {
	return r.srv.URL + path
}

// events returns the notifications at path as "EVENT ids".
func (r *eventReceiver) events(path string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, n := range r.got[path] {
		ids := "-"
		if d := n.EventDetail; d != nil {
			ids = strings.Join(append(slices.Clone(d.ApiInvokerIds), d.ApiIds...), ",")
		}
		out = append(out, string(n.Events)+" "+ids)
	}
	return out
}

// wait waits for n notifications at path: the immediate report goes after
// the answer to the subscription.
func (r *eventReceiver) wait(t *testing.T, path string, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(r.events(path)) < n && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
}

func (r *eventReceiver) check(t *testing.T, path string, want ...string) {
	t.Helper()
	if got := r.events(path); !slices.Equal(got, want) {
		t.Errorf("%s: %q, want %q", path, got, want)
	}
}

// send makes a request with a body of the media type, and returns the status
// and the body of the answer.
func send(t *testing.T, client *http.Client, method, url, mediaType, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if mediaType != "" {
		req.Header.Set("Content-Type", mediaType)
	}
	rsp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rsp.Body.Close() }()
	b, _ := io.ReadAll(rsp.Body)
	return rsp.StatusCode, b
}

func problemOf(t *testing.T, body []byte) models.ProblemDetails {
	t.Helper()
	var pd models.ProblemDetails
	if err := json.Unmarshal(body, &pd); err != nil {
		t.Fatalf("not a ProblemDetails: %s", body)
	}
	return pd
}

// TestEventsLifecycle covers the four operations of CAPIF_Events_API
// (TS 29.222 cl. 8.3.2) on CAPIF-3: the features of both ends, the PUT, the
// JSON merge patch (RFC 7396) checked as a PUT, and SUBSCRIPTION_NOT_FOUND
// after the deletion (TS 29.500 table 5.2.7.2-1).
func TestEventsLifecycle(t *testing.T) {
	logs := captureLog(t)
	tc := newTestCCF(t)
	ctx := context.Background()
	api := eventsClient(tc.internal.URL, &http.Client{})

	req := newSubscription("https://192.0.2.1:8000/capif-notify/v1/events", "1F", evOffboarded, evRevoked)
	req.EventFilters = []models.CapifEventFilter{{}, {}}
	created, err := subscribe(tc.internal.URL, &http.Client{}, "nef-aef", req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	id := path.Base(created.Location)
	if u, err := uuid.Parse(id); err != nil || u.Version() != 4 ||
		created.Location != tc.server.internalRoot()+"/capif-events/v1/nef-aef/subscriptions/"+id {
		t.Fatalf("Location %q", created.Location)
	}
	if got := created.EventSubscription; got.SupportedFeatures != "4" || len(got.EventFilters) != 2 ||
		got.NotificationDestination != req.NotificationDestination || len(got.Events) != 2 {
		t.Fatalf("POST: %+v", got)
	}

	// Without Enhanced_event_report, neither eventFilters nor eventReq.
	plain := *req
	plain.SupportedFeatures = "3"
	plain.EventReq = &models.ReportingInformation{ImmRep: true}
	created2, err := subscribe(tc.internal.URL, &http.Client{}, "nef-aef", &plain)
	if err != nil || created2.EventSubscription.SupportedFeatures != "0" ||
		created2.EventSubscription.EventFilters != nil || created2.EventSubscription.EventReq != nil {
		t.Fatalf("POST without the feature: %+v %v", created2, err)
	}

	// PUT: the features of the creation, the attributes of eventReq that
	// CAPIF uses, and none of the features the CCF does not support.
	ind := &Events.IndEventSubscRequest{SubscriberId: ptr("nef-aef"), SubscriptionId: &id}
	put := *req
	put.NotificationDestination = "https://192.0.2.1:8000/other"
	put.SupportedFeatures = "0"
	put.EventReq = &models.ReportingInformation{
		NotifMethod: models.SmfEventExposureNotificationMethod_ONE_TIME, SampRatio: 50, MaxReportNbr: 5,
	}
	put.RequestTestNotification = true
	updated, err := api.IndividualCAPIFEventsSubscriptionDocumentApi.UpdateIndEventSubsc(ctx, ind, &put)
	if err != nil {
		t.Fatalf("PUT: %v", err)
	}
	if got := updated.EventSubscription; got.SupportedFeatures != "4" || got.EventReq == nil ||
		got.EventReq.SampRatio != 0 || got.EventReq.MaxReportNbr != 5 || got.RequestTestNotification ||
		got.NotificationDestination != put.NotificationDestination {
		t.Fatalf("PUT: %+v %+v", got, got.EventReq)
	}

	// PATCH: eventReq merged, the attributes out of EventSubscriptionPatch
	// ignored.
	uri := tc.internal.URL + "/capif-events/v1/nef-aef/subscriptions/" + id
	code, body := send(t, &http.Client{}, http.MethodPatch, uri, "application/merge-patch+json",
		`{"eventReq":{"maxReportNbr":2,"notifMethod":null},"supportedFeatures":"0",`+
			`"notificationDestination":"https://192.0.2.1:8000/patched"}`)
	var patched models.CapifEventSubscription
	if err = json.Unmarshal(body, &patched); code != http.StatusOK || err != nil {
		t.Fatalf("PATCH: %d %s", code, body)
	}
	if r := patched.EventReq; r == nil || r.MaxReportNbr != 2 || r.NotifMethod != "" ||
		patched.SupportedFeatures != "4" || patched.NotificationDestination != "https://192.0.2.1:8000/patched" ||
		len(patched.Events) != 2 || len(patched.EventFilters) != 2 {
		t.Fatalf("PATCH: %s", body)
	}
	// The result is checked: one event with two filters.
	_, err = api.IndividualCAPIFEventsSubscriptionDocumentApi.ModifyIndEventSubsc(ctx, ind,
		&models.CapifEventSubscriptionPatch{Events: []models.CapifEvent{evOffboarded}})
	if code, apiErr := status(t, err); code != http.StatusBadRequest ||
		problem(t, apiErr).Cause != "OPTIONAL_IE_INCORRECT" {
		t.Fatalf("PATCH with a filter too many: %d %s", code, apiErr.RawBody)
	}
	modified, err := api.IndividualCAPIFEventsSubscriptionDocumentApi.ModifyIndEventSubsc(ctx, ind,
		&models.CapifEventSubscriptionPatch{
			Events: []models.CapifEvent{evOffboarded}, EventFilters: []models.CapifEventFilter{{}},
		})
	if err != nil || modified.NoContent || len(modified.EventSubscription.Events) != 1 {
		t.Fatalf("PATCH: %+v %v", modified, err)
	}
	for _, c := range []struct {
		mediaType, body string
		status          int
		cause           string
	}{
		{"application/merge-patch+json", `{"notificationDestination":null}`, 400, "MANDATORY_IE_MISSING"},
		{"application/merge-patch+json", `[1]`, 400, "INVALID_MSG_FORMAT"},
		{"application/merge-patch+json", `{"events":"all"}`, 400, "INVALID_MSG_FORMAT"},
		{"application/json", `{}`, 415, ""},
	} {
		code, body := send(t, &http.Client{}, http.MethodPatch, uri, c.mediaType, c.body)
		if pd := problemOf(t, body); code != c.status || pd.Cause != c.cause {
			t.Fatalf("PATCH %s %s: %d %s", c.mediaType, c.body, code, body)
		}
	}

	// DELETE, and the subscription is gone.
	if _, err = api.IndividualCAPIFEventsSubscriptionDocumentApi.DeleteIndEventSubsc(ctx, ind); err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	_, err = api.IndividualCAPIFEventsSubscriptionDocumentApi.DeleteIndEventSubsc(ctx, ind)
	if code, apiErr := status(t, err); code != http.StatusNotFound || problem(t, apiErr).Cause != "SUBSCRIPTION_NOT_FOUND" {
		t.Fatalf("DELETE again: %d %s", code, apiErr.RawBody)
	}
	_, err = api.IndividualCAPIFEventsSubscriptionDocumentApi.UpdateIndEventSubsc(ctx, ind, &put)
	if code, _ := status(t, err); code != http.StatusNotFound {
		t.Fatalf("PUT after DELETE: %d", code)
	}
	code, body = send(t, &http.Client{}, http.MethodPatch, uri, "application/merge-patch+json", `{}`)
	if pd := problemOf(t, body); code != http.StatusNotFound || pd.Cause != "SUBSCRIPTION_NOT_FOUND" {
		t.Fatalf("PATCH after DELETE: %d %s", code, body)
	}

	logs.expect(t,
		"Event subscription "+id+" of nef-aef created: API_INVOKER_OFFBOARDED, "+
			"API_INVOKER_AUTHORIZATION_REVOKED, features 4",
		"Event subscription "+path.Base(created2.Location)+" of nef-aef created: API_INVOKER_OFFBOARDED, "+
			"API_INVOKER_AUTHORIZATION_REVOKED, features 0",
		"Event subscription "+id+" of nef-aef updated: API_INVOKER_OFFBOARDED, features 4",
		"Event subscription "+id+" of nef-aef deleted",
		`DELETE of event subscription "`+id+`" of "nef-aef" refused: 404, SUBSCRIPTION_NOT_FOUND`)
}

// TestEventsIdentities covers the subscribers of each interface (TS 29.222
// cl. 5.4.2.2.2 step 1): on CAPIF-3, an AEF of the API provider of the client
// certificate; on CAPIF-5, the API management function of its NF instance;
// on CAPIF-1e, the API invoker of the client certificate, only for the
// availability of the service APIs.
func TestEventsIdentities(t *testing.T) {
	tc := newTestCCF(t)
	tc.withCapif5()
	conf := tc.server.Config().Configuration
	conf.Providers = append(conf.Providers, factory.Provider{
		Name: "other", ApfId: "other-apf", AefIds: []string{"other-aef"}, NfInstanceId: testOtherId,
	})
	forbidden := func(name string, err error) {
		t.Helper()
		if code, apiErr := status(t, err); code != http.StatusForbidden || problem(t, apiErr).Cause != "" {
			t.Fatalf("%s: %d %s", name, code, apiErr.RawBody)
		}
	}
	client := &http.Client{}
	aefSub := newSubscription("https://192.0.2.1/events", "4", evOffboarded)

	nef := tc.internalAs(t, peerState(t, testNefId))
	created, err := subscribe(nef, client, "nef-aef", aefSub)
	if err != nil {
		t.Fatalf("CAPIF-3: %v", err)
	}
	_, err = subscribe(tc.internalAs(t, peerState(t, testOtherId)), client, "nef-aef", aefSub)
	forbidden("another API provider", err)
	_, err = subscribe(nef, client, "unknown-aef", aefSub)
	forbidden("an unknown AEF", err)
	// The subscription of another subscriber does not exist for it.
	id := path.Base(created.Location)
	_, err = eventsClient(tc.internalAs(t, peerState(t, testOtherId)), client).
		IndividualCAPIFEventsSubscriptionDocumentApi.DeleteIndEventSubsc(context.Background(),
		&Events.IndEventSubscRequest{SubscriberId: ptr("other-aef"), SubscriptionId: &id})
	if code, apiErr := status(t, err); code != http.StatusNotFound || problem(t, apiErr).Cause != "SUBSCRIPTION_NOT_FOUND" {
		t.Fatalf("the subscription of another AEF: %d %s", code, apiErr.RawBody)
	}

	mgmt := tc.capif5As(t, peerState(t, testMgmtId))
	created, err = subscribe(mgmt, client, "nef-mgmt", newSubscription("https://192.0.2.1/events", "4", evOnboarded))
	if err != nil || created.Location != "https://ccf.akma.test:8022/capif-events/v1/nef-mgmt/subscriptions/"+
		path.Base(created.Location) {
		t.Fatalf("CAPIF-5: %+v %v", created, err)
	}
	_, err = subscribe(tc.capif5As(t, peerState(t, testNefId)), client, "nef-mgmt", aefSub)
	forbidden("another NF instance on CAPIF-5", err)
	_, err = subscribe(mgmt, client, "nef-aef", aefSub)
	forbidden("an AEF on CAPIF-5", err)
	_, err = subscribe(tc.capif5As(t, nil), client, "nef-mgmt", aefSub)
	forbidden("CAPIF-5 without a certificate", err)

	inv := tc.onboard(t, "af1-external")
	invId := inv.details.ApiInvokerId
	invClient := tc.client(&inv.cert, 0, false)
	created, err = subscribe(tc.external.URL, invClient, invId,
		newSubscription("https://192.168.16.129:8091/capif/events", "4", evAvailable, evUnavailable))
	if err != nil || created.Location != tc.server.externalRoot()+"/capif-events/v1/"+invId+"/subscriptions/"+
		path.Base(created.Location) {
		t.Fatalf("CAPIF-1e: %+v %v", created, err)
	}
	_, err = subscribe(tc.external.URL, invClient, invId,
		newSubscription("https://192.168.16.129:8091/capif/events", "4", evOnboarded))
	forbidden("an API invoker to the onboardings", err)
	other := tc.onboard(t, "af1-external")
	_, err = subscribe(tc.external.URL, invClient, other.details.ApiInvokerId,
		newSubscription("https://192.168.16.129:8091/capif/events", "4", evAvailable))
	forbidden("another API invoker", err)
	_, err = subscribe(tc.external.URL, tc.client(nil, 0, false), invId,
		newSubscription("https://192.168.16.129:8091/capif/events", "4", evAvailable))
	forbidden("an API invoker without a certificate", err)
	_, err = subscribe(tc.external.URL, invClient, invId,
		newSubscription("https://192.0.2.7/capif/events", "4", evAvailable))
	if code, apiErr := status(t, err); code != http.StatusBadRequest ||
		problem(t, apiErr).Cause != "MANDATORY_IE_INCORRECT" {
		t.Fatalf("a host out of the certificate: %d %s", code, apiErr.RawBody)
	}

	// The offboarding ends the subscriptions of the API invoker.
	tc.offboard(t, inv)
	if _, ok := tc.ctx.Subscription(ccf_context.SubscriberInvoker, invId, path.Base(created.Location)); ok {
		t.Fatal("the subscription of the API invoker survived its offboarding")
	}
}

// TestEventsRefused covers the checks of EventSubscription (TS 29.222
// tables 8.3.4.2.2-1 and 8.3.4.2.5-1): with Enhanced_event_report, the
// filters and eventReq are checked; without it, they are ignored.
func TestEventsRefused(t *testing.T) {
	logs := captureLog(t)
	tc := newTestCCF(t)
	uri := tc.internal.URL + "/capif-events/v1/nef-aef/subscriptions"
	dest := `"notificationDestination":"https://192.0.2.1/events"`
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	offboardedWith := func(more string) string {
		return `{"events":["API_INVOKER_OFFBOARDED"],` + dest + `,"supportedFeatures":"4",` + more + `}`
	}
	for _, c := range []struct {
		name, body          string
		status              int
		cause, param, extra string
	}{
		{"unknown event", `{"events":["SERVICE_API_UPDATE"],` + dest + `,"supportedFeatures":"4"}`,
			400, "MANDATORY_IE_INCORRECT", "/events/0", ""},
		{"second event unknown", `{"events":["SERVICE_API_AVAILABLE","NOT_AN_EVENT"],` + dest + `,"supportedFeatures":"4"}`,
			400, "MANDATORY_IE_INCORRECT", "/events/1", ""},
		{"no event", `{"events":[],` + dest + `,"supportedFeatures":"4"}`, 400, "MANDATORY_IE_MISSING", "/events", ""},
		{"no destination", `{"events":["SERVICE_API_AVAILABLE"],"supportedFeatures":"4"}`,
			400, "MANDATORY_IE_MISSING", "/notificationDestination", ""},
		{"http destination", `{"events":["SERVICE_API_AVAILABLE"],"notificationDestination":"http://192.0.2.1/e",` +
			`"supportedFeatures":"4"}`, 400, "MANDATORY_IE_INCORRECT", "/notificationDestination", ""},
		{"no features", `{"events":["SERVICE_API_AVAILABLE"],` + dest + `}`,
			400, "MANDATORY_IE_MISSING", "/supportedFeatures", ""},
		{"bad features", `{"events":["SERVICE_API_AVAILABLE"],` + dest + `,"supportedFeatures":"x"}`,
			400, "MANDATORY_IE_INCORRECT", "/supportedFeatures", ""},
		{"filters of other events", `{"events":["API_INVOKER_OFFBOARDED","SERVICE_API_AVAILABLE"],` + dest +
			`,"supportedFeatures":"4","eventFilters":[{}]}`, 400, "OPTIONAL_IE_INCORRECT", "/eventFilters", ""},
		{"apiIds of an invoker event", offboardedWith(`"eventFilters":[{"apiIds":["a"]}]`),
			400, "OPTIONAL_IE_INCORRECT", "/eventFilters/0/apiIds", ""},
		{"apiInvokerIds of availability", `{"events":["SERVICE_API_AVAILABLE"],` + dest +
			`,"supportedFeatures":"4","eventFilters":[{"apiInvokerIds":["a"]}]}`,
			400, "OPTIONAL_IE_INCORRECT", "/eventFilters/0/apiInvokerIds", ""},
		{"empty list", offboardedWith(`"eventFilters":[{"apiInvokerIds":[]}]`),
			400, "OPTIONAL_IE_INCORRECT", "/eventFilters/0/apiInvokerIds", ""},
		{"PERIODIC without repPeriod", offboardedWith(`"eventReq":{"notifMethod":"PERIODIC"}`),
			400, "MANDATORY_IE_MISSING", "/eventReq/repPeriod", ""},
		{"unknown notifMethod", offboardedWith(`"eventReq":{"notifMethod":"SOMETIMES"}`),
			400, "OPTIONAL_IE_INCORRECT", "/eventReq/notifMethod", ""},
		{"negative maxReportNbr", offboardedWith(`"eventReq":{"maxReportNbr":-1}`),
			400, "OPTIONAL_IE_INCORRECT", "/eventReq/maxReportNbr", ""},
		{"monDur in the past", offboardedWith(`"eventReq":{"monDur":"` + past + `"}`),
			400, "OPTIONAL_IE_INCORRECT", "/eventReq/monDur", ""},
		{"not JSON", `{"events":`, 400, "INVALID_MSG_FORMAT", "", ""},
	} {
		code, body := send(t, &http.Client{}, http.MethodPost, uri, "application/json", c.body)
		pd := problemOf(t, body)
		param := ""
		if len(pd.InvalidParams) > 0 {
			param = pd.InvalidParams[0].Param
		}
		if code != c.status || pd.Cause != c.cause || param != c.param {
			t.Errorf("%s: %d %s", c.name, code, body)
		}
	}
	if code, _ := send(t, &http.Client{}, http.MethodPost, uri, "text/plain", "{}"); code != 415 {
		t.Errorf("text/plain: %d", code)
	}

	// Without the feature, the filters and eventReq are ignored.
	code, body := send(t, &http.Client{}, http.MethodPost, uri, "application/json",
		`{"events":["API_INVOKER_OFFBOARDED"],"eventFilters":[{"apiIds":[]}],"eventReq":{"notifMethod":"SOMETIMES"},`+
			dest+`,"supportedFeatures":"0","requestTestNotification":true}`)
	if code != http.StatusCreated || strings.Contains(string(body), "eventFilters") ||
		strings.Contains(string(body), "eventReq") || strings.Contains(string(body), "requestTestNotification") ||
		!strings.Contains(string(body), `"supportedFeatures":"0"`) {
		t.Fatalf("without the feature: %d %s", code, body)
	}
	logs.expect(t,
		`Event subscription of "nef-aef" refused: 400, MANDATORY_IE_INCORRECT, `+
			`/events/0: not an event that the CCF detects`,
		`Event subscription of "nef-aef" refused: 415`)
}

// TestEventsNotifications runs the events of the CCF through its interfaces
// (TS 29.222 cl. 5.4.2.4; TS 33.122 cl. 6.8 step 7): the immediate report, the
// onboardings and offboardings, and the publications.
func TestEventsNotifications(t *testing.T) {
	logs := captureLog(t)
	tc := newTestCCF(t)
	tc.withCapif5()
	r := newEventReceiver(t, nil, nil)
	r.trust(tc, ccf_context.SubscriberAef, ccf_context.SubscriberApiManagement)
	api := tc.publish(t)
	early := tc.onboard(t, "af1-external")

	// The NEF, as in the laboratory: the offboardings and the revocations.
	nefSub := newSubscription(r.url("/nef"), "4", evOffboarded, evRevoked)
	nefSub.EventFilters = []models.CapifEventFilter{{}, {}}
	nefCreated, err := subscribe(tc.internal.URL, &http.Client{}, "nef-aef", nefSub)
	if err != nil {
		t.Fatal(err)
	}
	mgmtSub := newSubscription(r.url("/mgmt"), "4", evOnboarded, evOffboarded, evAvailable, evUnavailable)
	mgmtSub.EventReq = &models.ReportingInformation{ImmRep: true}
	mgmtCreated, err := subscribe(tc.capif5As(t, peerState(t, testMgmtId)), &http.Client{}, "nef-mgmt", mgmtSub)
	if err != nil {
		t.Fatal(err)
	}
	r.wait(t, "/mgmt", 2)
	r.check(t, "/mgmt", "API_INVOKER_ONBOARDED "+early.details.ApiInvokerId, "SERVICE_API_AVAILABLE "+api.ApiId)

	later := tc.onboard(t, "af1-external")
	tc.securityMethod(t, later, models.CapifSecurityMethod_OAUTH)
	tc.offboard(t, later)
	tc.offboard(t, early)
	again := tc.publish(t)
	if _, err = tc.publishAPI().IndividualAPFPublishedAPIDocumentApi.DeleteIndAPFPubAPI(context.Background(),
		&PublishService.IndAPFPubAPIRequest{ApfId: ptr("nef-apf"), ServiceApiId: &again.ApiId}); err != nil {
		t.Fatal(err)
	}
	tc.ctx.WaitNotifications()

	later_ := later.details.ApiInvokerId
	r.check(t, "/nef", "API_INVOKER_OFFBOARDED "+later_)
	r.check(t, "/mgmt", "API_INVOKER_ONBOARDED "+early.details.ApiInvokerId, "SERVICE_API_AVAILABLE "+api.ApiId,
		"API_INVOKER_ONBOARDED "+later_, "API_INVOKER_OFFBOARDED "+later_, "SERVICE_API_UNAVAILABLE "+api.ApiId,
		"SERVICE_API_AVAILABLE "+again.ApiId, "SERVICE_API_UNAVAILABLE "+again.ApiId)
	r.mu.Lock()
	for p, created := range map[string]*Events.CreateEventSubscResponse{"/nef": nefCreated, "/mgmt": mgmtCreated} {
		for _, n := range r.got[p] {
			if n.SubscriptionId != path.Base(created.Location) {
				t.Errorf("%s: subscriptionId %s", p, n.SubscriptionId)
			}
		}
	}
	r.mu.Unlock()
	logs.expect(t,
		"API_INVOKER_OFFBOARDED notified to nef-aef (subscription "+path.Base(nefCreated.Location)+"): 204",
		"Event subscription "+path.Base(mgmtCreated.Location)+" of nef-mgmt created: API_INVOKER_ONBOARDED, "+
			"API_INVOKER_OFFBOARDED, SERVICE_API_AVAILABLE, SERVICE_API_UNAVAILABLE, features 4")
}

// TestEventsInvokerNotification covers a notification to an API invoker: the
// CCF checks it as an HTTPS server by its certificate, from the CA of the
// CCF with the host of the destination, and gives the certificate of
// CAPIF-1e as client certificate (TS 33.122 cl. 6.3.1.1), with its OCSP
// response in TLS 1.3 (RFC 8446 cl. 4.4.2.1).
func TestEventsInvokerNotification(t *testing.T) {
	tc := newTestCCF(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	inv := tc.onboardTo(t, "af1-external", "https://"+l.Addr().String()+"/capif/notify")
	r := newEventReceiver(t, &tls.Config{
		Certificates: []tls.Certificate{inv.cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    tc.caPool,
	}, l)
	if _, err = subscribe(tc.external.URL, tc.client(&inv.cert, 0, false), inv.details.ApiInvokerId,
		newSubscription(r.url("/capif/events"), "4", evAvailable)); err != nil {
		t.Fatal(err)
	}
	api := tc.publish(t)
	tc.ctx.WaitNotifications()
	r.check(t, "/capif/events", "SERVICE_API_AVAILABLE "+api.ApiId)
	r.mu.Lock()
	peer, staple := r.peers["/capif/events"], r.staples["/capif/events"]
	r.mu.Unlock()
	if peer == nil || peer.Subject.CommonName != "ccf" {
		t.Fatalf("client certificate of the CCF: %v", peer)
	}
	resp, err := ocsp.ParseResponseForCert(staple, peer, tc.ctx.CaCertificate())
	if err != nil || resp.Status != ocsp.Good {
		t.Fatalf("OCSP response of the client certificate: %v", err)
	}
}
