package context

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/logger"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

const (
	onboarded   = models.CapifEvent_API_INVOKER_ONBOARDED
	offboarded  = models.CapifEvent_API_INVOKER_OFFBOARDED
	available   = models.CapifEvent_SERVICE_API_AVAILABLE
	unavailable = models.CapifEvent_SERVICE_API_UNAVAILABLE
)

func ptr[T any](v T) *T { return &v }

// eventsContext is a CCF context with two API providers, each with an AEF
// and an API management function, and two invoker profiles.
func eventsContext(t *testing.T, retries int) *CCFContext {
	t.Helper()
	cfg := &factory.Config{Configuration: &factory.Configuration{
		Providers: []factory.Provider{
			{
				Name: "nef", ApfId: "nef-apf", AefIds: []string{"nef-aef"},
				ApiManagement: &factory.ApiManagement{Id: "nef-mgmt"},
			},
			{
				Name: "other", ApfId: "other-apf", AefIds: []string{"other-aef"},
				ApiManagement: &factory.ApiManagement{Id: "other-mgmt"},
			},
		},
		InvokerProfiles: []factory.InvokerProfile{
			{Name: "akma", Apis: []string{"3gpp-akma"}},
			{Name: "other", Apis: []string{"3gpp-other"}},
		},
	}}
	n, err := newNotifier(&factory.Notifications{Timeout: "1s", Retries: ptr(retries)})
	if err != nil {
		t.Fatal(err)
	}
	return &CCFContext{
		cfg: cfg, invokers: map[string]*Invoker{}, apis: map[string]*PublishedAPI{},
		subs: map[string]*subscription{}, notifier: n, Now: time.Now,
	}
}

func (c *CCFContext) testPublish(t *testing.T, apfId, aefId, name string) PublishedAPI {
	t.Helper()
	d, _ := c.Publish(apfId, models.CapifServiceApiDescription{
		ApiName: name, AefProfiles: []models.CapifAefProfile{{AefId: aefId}},
	})
	return PublishedAPI{ApfId: apfId, Description: d}
}

// testInvoker onboards an API invoker of the profile, with a security
// context for the AEFs given.
func (c *CCFContext) testInvoker(id, profile string, aefs ...string) Invoker {
	inv := &Invoker{Id: id, Profile: profile}
	if len(aefs) > 0 {
		inv.Security = &SecurityContext{Aefs: aefs}
	}
	c.mu.Lock()
	c.invokers[id] = inv
	c.mu.Unlock()
	return copyInvoker(inv)
}

func (c *CCFContext) subscriber(kind SubscriberKind, id string) Subscriber {
	sub := Subscriber{Kind: kind, Id: id}
	switch kind {
	case SubscriberAef:
		sub.Provider, _ = c.cfg.ProviderOfAef(id)
	case SubscriberApiManagement:
		sub.Provider, _ = c.cfg.ProviderOfApiManagement(id)
	case SubscriberInvoker:
		sub.Apis = []string{"3gpp-akma"}
	}
	return sub
}

// receiver is a fake event subscriber: an HTTPS server, with HTTP/2 too, that
// records the notifications it accepts, by path.
type receiver struct {
	srv *httptest.Server

	mu       sync.Mutex
	got      map[string][]models.CapifEventNotification
	requests map[string]int
	protos   map[string]bool
	conns    int
	bad      []string
	// status answers the n-th request to a path; 204 without it.
	status func(path string, n int) (int, string)
}

func newReceiver(t *testing.T, c *CCFContext) *receiver {
	t.Helper()
	r := &receiver{
		got: map[string][]models.CapifEventNotification{}, requests: map[string]int{}, protos: map[string]bool{},
	}
	r.srv = httptest.NewUnstartedServer(http.HandlerFunc(r.serve))
	r.srv.EnableHTTP2 = true
	r.srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			r.mu.Lock()
			r.conns++
			r.mu.Unlock()
		}
	}
	r.srv.StartTLS()
	t.Cleanup(r.srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(r.srv.Certificate())
	for _, kind := range []SubscriberKind{SubscriberInvoker, SubscriberAef, SubscriberApiManagement} {
		c.SetNotificationTLS(kind, &tls.Config{RootCAs: pool})
	}
	return r
}

func (r *receiver) serve(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.requests[req.URL.Path]++
	n := r.requests[req.URL.Path]
	r.protos[req.Proto] = true
	status := r.status
	r.mu.Unlock()

	code, location := http.StatusNoContent, ""
	if status != nil {
		code, location = status(req.URL.Path, n)
	}
	r.mu.Lock()
	if req.Method != http.MethodPost || req.Header.Get("Content-Type") != "application/json" {
		r.bad = append(r.bad, req.Method+" "+req.Header.Get("Content-Type"))
	}
	if code/100 == 2 {
		var note models.CapifEventNotification
		if err := json.Unmarshal(body, &note); err != nil {
			r.bad = append(r.bad, string(body))
		}
		r.got[req.URL.Path] = append(r.got[req.URL.Path], note)
	}
	r.mu.Unlock()
	if location != "" {
		w.Header().Set("Location", location)
	}
	w.WriteHeader(code)
}

// events returns the notifications accepted at path as "EVENT ids", with "-"
// for a notification without eventDetail.
func (r *receiver) events(path string) []string {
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

func (r *receiver) count(path string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.requests[path]
}

func (r *receiver) connections() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.conns
}

func (r *receiver) subscription(path, features string, events ...models.CapifEvent) models.CapifEventSubscription {
	return models.CapifEventSubscription{
		Events: events, NotificationDestination: r.srv.URL + path, SupportedFeatures: features,
	}
}

func (r *receiver) check(t *testing.T, path string, want ...string) {
	t.Helper()
	if got := r.events(path); !slices.Equal(got, want) {
		t.Errorf("%s: %q, want %q", path, got, want)
	}
}

// TestEventVisibility covers who sees what: the AEF, the API invokers with one
// of its service APIs in the profile and those with a security context for
// it, and the service APIs it exposes; the API management function, the same
// for the service APIs of its provider; the API invoker, the service APIs of
// its profile.
func TestEventVisibility(t *testing.T) {
	c := eventsContext(t, 0)
	r := newReceiver(t, c)
	akma := c.testPublish(t, "nef-apf", "nef-aef", "3gpp-akma")
	other := c.testPublish(t, "other-apf", "other-aef", "3gpp-other")
	a := c.testInvoker("inv-a", "akma", "nef-aef")
	b := c.testInvoker("inv-b", "other", "other-aef")
	noSecurity := c.testInvoker("inv-c", "akma")

	all := []models.CapifEvent{onboarded, offboarded, available, unavailable}
	c.CreateSubscription(c.subscriber(SubscriberAef, "nef-aef"), r.subscription("/aef", "4", all...))
	c.CreateSubscription(c.subscriber(SubscriberApiManagement, "nef-mgmt"), r.subscription("/mgmt", "4", all...))
	c.CreateSubscription(c.subscriber(SubscriberAef, "other-aef"), r.subscription("/other", "4", all...))
	c.CreateSubscription(c.subscriber(SubscriberInvoker, "inv-x"),
		r.subscription("/invoker", "4", available, unavailable))

	for _, inv := range []Invoker{a, b, noSecurity} {
		c.InvokerEvent(onboarded, inv)
	}
	for _, inv := range []Invoker{a, b, noSecurity} {
		c.InvokerEvent(offboarded, inv)
	}
	c.ApiEvent(available, akma)
	c.ApiEvent(unavailable, other)
	c.WaitNotifications()

	r.check(t, "/aef", "API_INVOKER_ONBOARDED inv-a", "API_INVOKER_ONBOARDED inv-c", "API_INVOKER_OFFBOARDED inv-a",
		"SERVICE_API_AVAILABLE "+akma.Description.ApiId)
	r.check(t, "/mgmt", "API_INVOKER_ONBOARDED inv-a", "API_INVOKER_ONBOARDED inv-c", "API_INVOKER_OFFBOARDED inv-a",
		"SERVICE_API_AVAILABLE "+akma.Description.ApiId)
	r.check(t, "/other", "API_INVOKER_ONBOARDED inv-b", "API_INVOKER_OFFBOARDED inv-b",
		"SERVICE_API_UNAVAILABLE "+other.Description.ApiId)
	r.check(t, "/invoker", "SERVICE_API_AVAILABLE "+akma.Description.ApiId)
	if len(r.bad) > 0 {
		t.Fatalf("bad requests: %q", r.bad)
	}
}

// TestEventFilters covers the filters of Enhanced_event_report (TS 29.222
// table 8.3.4.2.2-1): a filter by event, an empty filter does not filter, and
// a repeated event passes what one of its filters passes. Without the
// feature, the filters do not apply and the notifications have no
// eventDetail.
func TestEventFilters(t *testing.T) {
	c := eventsContext(t, 0)
	r := newReceiver(t, c)
	akma := c.testPublish(t, "nef-apf", "nef-aef", "3gpp-akma")
	akma2 := c.testPublish(t, "nef-apf", "nef-aef", "3gpp-akma-2")
	a := c.testInvoker("inv-a", "akma")
	b := c.testInvoker("inv-b", "akma")
	d := c.testInvoker("inv-d", "akma")
	mgmt := c.subscriber(SubscriberApiManagement, "nef-mgmt")

	filtered := r.subscription("/filtered", "4", onboarded, available)
	filtered.EventFilters = []models.CapifEventFilter{{ApiInvokerIds: []string{"inv-a"}}, {}}
	c.CreateSubscription(mgmt, filtered)
	twice := r.subscription("/twice", "4", onboarded, available, onboarded)
	twice.EventFilters = []models.CapifEventFilter{
		{ApiInvokerIds: []string{"inv-a"}}, {ApiIds: []string{akma2.Description.ApiId}}, {ApiInvokerIds: []string{"inv-b"}},
	}
	c.CreateSubscription(mgmt, twice)
	plain := r.subscription("/plain", "0", onboarded)
	plain.EventFilters = []models.CapifEventFilter{{ApiInvokerIds: []string{"inv-a"}}}
	c.CreateSubscription(mgmt, plain)

	for _, inv := range []Invoker{a, b, d} {
		c.InvokerEvent(onboarded, inv)
	}
	c.ApiEvent(available, akma)
	c.ApiEvent(available, akma2)
	c.WaitNotifications()

	r.check(t, "/filtered", "API_INVOKER_ONBOARDED inv-a", "SERVICE_API_AVAILABLE "+akma.Description.ApiId,
		"SERVICE_API_AVAILABLE "+akma2.Description.ApiId)
	r.check(t, "/twice", "API_INVOKER_ONBOARDED inv-a", "API_INVOKER_ONBOARDED inv-b",
		"SERVICE_API_AVAILABLE "+akma2.Description.ApiId)
	r.check(t, "/plain", "API_INVOKER_ONBOARDED -", "API_INVOKER_ONBOARDED -", "API_INVOKER_ONBOARDED -")
}

// TestEventPeriodic covers PERIODIC: the occurrences of each event in the
// period go in one notification at its end; a period without occurrences
// sends nothing.
func TestEventPeriodic(t *testing.T) {
	saved := repPeriodUnit
	repPeriodUnit = 50 * time.Millisecond
	t.Cleanup(func() { repPeriodUnit = saved })
	c := eventsContext(t, 0)
	r := newReceiver(t, c)
	akma := c.testPublish(t, "nef-apf", "nef-aef", "3gpp-akma")
	a := c.testInvoker("inv-a", "akma")
	b := c.testInvoker("inv-b", "akma")
	mgmt := c.subscriber(SubscriberApiManagement, "nef-mgmt")

	sub := r.subscription("/periodic", "4", onboarded, available, unavailable)
	sub.EventReq = &models.ReportingInformation{
		NotifMethod: models.SmfEventExposureNotificationMethod_PERIODIC, RepPeriod: 4,
	}
	id := c.CreateSubscription(mgmt, sub)
	c.InvokerEvent(onboarded, a)
	c.ApiEvent(available, akma)
	c.InvokerEvent(onboarded, b)
	c.InvokerEvent(onboarded, a)
	time.Sleep(50 * time.Millisecond)
	c.WaitNotifications()
	r.check(t, "/periodic")

	deadline := time.Now().Add(3 * time.Second)
	for len(r.events("/periodic")) < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	c.WaitNotifications()
	r.check(t, "/periodic", "API_INVOKER_ONBOARDED inv-a,inv-b", "SERVICE_API_AVAILABLE "+akma.Description.ApiId)
	time.Sleep(450 * time.Millisecond)
	c.WaitNotifications()
	r.check(t, "/periodic", "API_INVOKER_ONBOARDED inv-a,inv-b", "SERVICE_API_AVAILABLE "+akma.Description.ApiId)
	if !c.DeleteSubscription(SubscriberApiManagement, "nef-mgmt", id) {
		t.Fatal("subscription not deleted")
	}
}

// TestEventReportEnd covers the end of a subscription: the first report with
// ONE_TIME, maxReportNbr reports, and monDur; the immediate report counts.
func TestEventReportEnd(t *testing.T) {
	var logs bytes.Buffer
	logger.Log.SetOutput(&logs)
	t.Cleanup(func() { logger.Log.SetOutput(io.Discard) })
	c := eventsContext(t, 0)
	r := newReceiver(t, c)
	c.testPublish(t, "nef-apf", "nef-aef", "3gpp-akma")
	a := c.testInvoker("inv-a", "akma")
	b := c.testInvoker("inv-b", "akma")
	mgmt := c.subscriber(SubscriberApiManagement, "nef-mgmt")
	gone := func(id string) bool {
		_, ok := c.Subscription(SubscriberApiManagement, "nef-mgmt", id)
		return !ok
	}

	one := r.subscription("/one", "4", onboarded)
	one.EventReq = &models.ReportingInformation{NotifMethod: models.SmfEventExposureNotificationMethod_ONE_TIME}
	idOne := c.CreateSubscription(mgmt, one)
	limited := r.subscription("/max", "4", onboarded)
	limited.EventReq = &models.ReportingInformation{MaxReportNbr: 2}
	idMax := c.CreateSubscription(mgmt, limited)
	until := time.Now().Add(500 * time.Millisecond)
	monitored := r.subscription("/mon", "4", onboarded)
	monitored.EventReq = &models.ReportingInformation{MonDur: &until}
	idMon := c.CreateSubscription(mgmt, monitored)
	immediate := r.subscription("/imm", "4", onboarded)
	immediate.EventReq = &models.ReportingInformation{
		ImmRep: true, NotifMethod: models.SmfEventExposureNotificationMethod_ONE_TIME,
	}
	idImm := c.CreateSubscription(mgmt, immediate)
	c.ImmediateReport(idImm)

	c.InvokerEvent(onboarded, a)
	c.InvokerEvent(onboarded, b)
	c.InvokerEvent(onboarded, a)
	c.WaitNotifications()
	r.check(t, "/one", "API_INVOKER_ONBOARDED inv-a")
	r.check(t, "/max", "API_INVOKER_ONBOARDED inv-a", "API_INVOKER_ONBOARDED inv-b")
	r.check(t, "/mon", "API_INVOKER_ONBOARDED inv-a", "API_INVOKER_ONBOARDED inv-b", "API_INVOKER_ONBOARDED inv-a")
	r.check(t, "/imm", "API_INVOKER_ONBOARDED inv-a,inv-b")
	if !gone(idOne) || !gone(idMax) || !gone(idImm) || gone(idMon) {
		t.Fatal("ONE_TIME, maxReportNbr or the immediate report did not end their subscription")
	}

	deadline := time.Now().Add(3 * time.Second)
	for !gone(idMon) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !gone(idMon) {
		t.Fatal("monDur did not end the subscription")
	}
	c.InvokerEvent(onboarded, b)
	c.WaitNotifications()
	r.check(t, "/mon", "API_INVOKER_ONBOARDED inv-a", "API_INVOKER_ONBOARDED inv-b", "API_INVOKER_ONBOARDED inv-a")
	for _, line := range []string{
		"Event subscription " + idOne + " of nef-mgmt ended: one-time report",
		"Event subscription " + idMax + " of nef-mgmt ended: maximum number of reports reached",
		"Event subscription " + idMon + " of nef-mgmt ended: monitoring duration reached",
	} {
		if !strings.Contains(logs.String(), line) {
			t.Errorf("no %q in the log", line)
		}
	}
}

// TestEventImmediateReport covers immRep: a notification for each subscribed
// event with a state, with what the subscriber sees and its filters pass.
func TestEventImmediateReport(t *testing.T) {
	c := eventsContext(t, 0)
	r := newReceiver(t, c)
	akma := c.testPublish(t, "nef-apf", "nef-aef", "3gpp-akma")
	c.testPublish(t, "other-apf", "other-aef", "3gpp-other")
	c.testInvoker("inv-a", "akma")
	c.testInvoker("inv-b", "other")
	c.testInvoker("inv-c", "akma")
	aef := c.subscriber(SubscriberAef, "nef-aef")

	sub := r.subscription("/imm", "4", available, onboarded, offboarded, unavailable)
	sub.EventReq = &models.ReportingInformation{ImmRep: true}
	c.ImmediateReport(c.CreateSubscription(aef, sub))
	filtered := r.subscription("/filtered", "4", onboarded)
	filtered.EventFilters = []models.CapifEventFilter{{ApiInvokerIds: []string{"inv-c"}}}
	filtered.EventReq = &models.ReportingInformation{ImmRep: true}
	c.ImmediateReport(c.CreateSubscription(aef, filtered))
	c.ImmediateReport(c.CreateSubscription(aef, r.subscription("/none", "4", available, onboarded)))
	c.WaitNotifications()

	r.check(t, "/imm", "SERVICE_API_AVAILABLE "+akma.Description.ApiId, "API_INVOKER_ONBOARDED inv-a,inv-c")
	r.check(t, "/filtered", "API_INVOKER_ONBOARDED inv-c")
	r.check(t, "/none")
}

// TestNotificationDelivery covers the delivery (TS 29.222 cl. 7.6;
// TS 29.122 cl. 5.2.2.1, 5.2.5.2 and 5.2.10): HTTP/1.1 with the connection
// kept, the order of each subscription, the attempts after an error, one 307
// or 308 followed, and the notification discarded after the last attempt.
func TestNotificationDelivery(t *testing.T) {
	saved := notifyRetryBase
	notifyRetryBase = 20 * time.Millisecond
	t.Cleanup(func() { notifyRetryBase = saved })
	var logs bytes.Buffer
	logger.Log.SetOutput(&logs)
	t.Cleanup(func() { logger.Log.SetOutput(io.Discard) })

	c := eventsContext(t, 2)
	r := newReceiver(t, c)
	r.status = func(path string, n int) (int, string) {
		switch path {
		case "/retry":
			if n < 3 {
				return http.StatusServiceUnavailable, ""
			}
		case "/fail":
			return http.StatusInternalServerError, ""
		case "/redirect":
			return http.StatusTemporaryRedirect, r.srv.URL + "/moved"
		case "/twice":
			return http.StatusPermanentRedirect, r.srv.URL + "/redirect"
		case "/found":
			return http.StatusFound, r.srv.URL + "/moved"
		}
		return http.StatusNoContent, ""
	}
	a := c.testInvoker("inv-a", "akma")
	c.testPublish(t, "nef-apf", "nef-aef", "3gpp-akma")
	mgmt := c.subscriber(SubscriberApiManagement, "nef-mgmt")
	for _, path := range []string{"/retry", "/fail", "/redirect", "/twice", "/found"} {
		c.CreateSubscription(mgmt, r.subscription(path, "4", onboarded))
	}
	c.InvokerEvent(onboarded, a)
	c.WaitNotifications()

	r.check(t, "/retry", "API_INVOKER_ONBOARDED inv-a")
	r.check(t, "/fail")
	r.check(t, "/moved", "API_INVOKER_ONBOARDED inv-a")
	r.check(t, "/found")
	want := map[string]int{"/retry": 3, "/fail": 3, "/redirect": 4, "/moved": 1, "/twice": 3, "/found": 3}
	for path, n := range want {
		if got := r.count(path); got != n {
			t.Errorf("%s: %d requests, want %d", path, got, n)
		}
	}
	r.mu.Lock()
	if len(r.protos) != 1 || !r.protos["HTTP/1.1"] {
		t.Errorf("protocols %v, want HTTP/1.1", r.protos)
	}
	r.mu.Unlock()
	if !strings.Contains(logs.String(), "API_INVOKER_ONBOARDED notification to nef-mgmt") ||
		!strings.Contains(logs.String(), "discarded after 3 attempts") ||
		!strings.Contains(logs.String(), "API_INVOKER_ONBOARDED notified to nef-mgmt") {
		t.Errorf("log:\n%s", logs.String())
	}

	// The notifications of one subscription go in order, on the connection
	// kept.
	c2 := eventsContext(t, 0)
	r2 := newReceiver(t, c2)
	c2.testPublish(t, "nef-apf", "nef-aef", "3gpp-akma")
	c2.CreateSubscription(c2.subscriber(SubscriberAef, "nef-aef"), r2.subscription("/order", "4", onboarded))
	var want2 []string
	for _, id := range []string{"inv-1", "inv-2", "inv-3", "inv-4", "inv-5"} {
		c2.InvokerEvent(onboarded, c2.testInvoker(id, "akma"))
		want2 = append(want2, "API_INVOKER_ONBOARDED "+id)
	}
	c2.WaitNotifications()
	r2.check(t, "/order", want2...)
	if n := r2.connections(); n != 1 {
		t.Errorf("%d connections, want 1", n)
	}
}

// TestNotificationCancelled checks that the deletion of a subscription drops
// its queued notifications, also between two attempts.
func TestNotificationCancelled(t *testing.T) {
	saved := notifyRetryBase
	notifyRetryBase = 10 * time.Second
	t.Cleanup(func() { notifyRetryBase = saved })
	c := eventsContext(t, 2)
	r := newReceiver(t, c)
	release := make(chan struct{})
	r.status = func(path string, n int) (int, string) {
		if path == "/hold" && n == 1 {
			<-release
		}
		if path == "/error" {
			return http.StatusInternalServerError, ""
		}
		return http.StatusNoContent, ""
	}
	c.testPublish(t, "nef-apf", "nef-aef", "3gpp-akma")
	aef := c.subscriber(SubscriberAef, "nef-aef")
	hold := c.CreateSubscription(aef, r.subscription("/hold", "4", onboarded))
	failing := c.CreateSubscription(aef, r.subscription("/error", "4", onboarded))
	for _, id := range []string{"inv-1", "inv-2", "inv-3"} {
		c.InvokerEvent(onboarded, c.testInvoker(id, "akma"))
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && r.count("/hold")+r.count("/error") < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	if !c.DeleteSubscription(SubscriberAef, "nef-aef", hold) ||
		!c.DeleteSubscription(SubscriberAef, "nef-aef", failing) {
		t.Fatal("subscriptions not deleted")
	}
	close(release)
	done := make(chan struct{})
	go func() {
		c.WaitNotifications()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the deletion did not stop the attempts")
	}
	r.check(t, "/hold", "API_INVOKER_ONBOARDED inv-1")
	if n := r.count("/error"); n != 1 {
		t.Fatalf("%d attempts after the deletion", n)
	}
	if c.DeleteSubscription(SubscriberAef, "nef-aef", hold) {
		t.Fatal("deleted twice")
	}
}
