package context

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/free5gc/openapi/models"
)

const (
	invocationSuccess = models.CapifEvent_SERVICE_API_INVOCATION_SUCCESS
	invocationFailure = models.CapifEvent_SERVICE_API_INVOCATION_FAILURE
)

// testLog is an entry of an API invocation log.
func testLog(apiId, result string, at *time.Time) models.CapifLog {
	return models.CapifLog{
		ApiId: apiId, ApiName: "3gpp-akma", ApiVersion: "v1", ResourceName: "retrieve",
		Protocol: models.CapifProtocol_HTTP_1_1, Operation: models.CapifOperation_POST, Result: result,
		InvocationTime: at,
	}
}

func storeLog(c *CCFContext, aefId, invokerId string, logs ...models.CapifLog) string {
	return c.StoreInvocationLog(models.CapifInvocationLog{AefId: aefId, ApiInvokerId: invokerId, Logs: logs})
}

// summary writes InvocationLogs as "aef/invoker:result,result".
func summary(logs []models.CapifInvocationLog) string {
	var out []string
	for _, l := range logs {
		results := make([]string, len(l.Logs))
		for i, e := range l.Logs {
			results[i] = e.Result
		}
		out = append(out, l.AefId+"/"+l.ApiInvokerId+":"+strings.Join(results, ","))
	}
	return strings.Join(out, " ")
}

func allLogs(c *CCFContext, aefIds ...string) []models.CapifInvocationLog {
	return c.InvocationLogs(aefIds, func(string, string, time.Time, *models.CapifLog) bool { return true })
}

// TestInvocationLogStore covers the storage of the API invocation logs
// (TS 23.222 cl. 8.19.3 step 2 and NOTE 2): one InvocationLog by AEF and API
// invoker, the entries in the order of their time, which is the
// invocationTime or, without it, the arrival; for the retention and up to the
// maximum, the oldest to arrive leaving first.
func TestInvocationLogStore(t *testing.T) {
	c := eventsContext(t, 0)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	c.Now = func() time.Time { return now }
	c.logs.retention, c.logs.maxEntries = time.Hour, 4
	t1, t2, t3 := now.Add(-3*time.Minute), now.Add(-2*time.Minute), now.Add(-time.Minute)

	id := storeLog(c, "nef-aef", "inv-b", testLog("api", "201", &t2))
	if u, err := uuid.Parse(id); err != nil || u.Version() != 4 {
		t.Fatalf("logId %q", id)
	}
	storeLog(c, "nef-aef", "inv-a", testLog("api", "403", &t3), testLog("api", "200", &t1))
	storeLog(c, "other-aef", "inv-a", testLog("other", "204", nil))
	if got := summary(allLogs(c, "nef-aef")); got != "nef-aef/inv-a:200,403 nef-aef/inv-b:201" {
		t.Fatalf("by AEF and API invoker, in the order of time: %s", got)
	}
	if got := summary(allLogs(c, "nef-aef", "other-aef")); got != "nef-aef/inv-a:200,403 nef-aef/inv-b:201 other-aef/inv-a:204" {
		t.Fatalf("an entry without invocationTime, at its arrival: %s", got)
	}
	only := c.InvocationLogs([]string{"nef-aef"}, func(_, _ string, at time.Time, l *models.CapifLog) bool {
		return l.Result == "403" && at.Equal(t3)
	})
	if got := summary(only); got != "nef-aef/inv-a:403" {
		t.Fatalf("filtered: %s", got)
	}

	// The fifth entry: the first to arrive leaves.
	now = now.Add(30 * time.Minute)
	storeLog(c, "nef-aef", "inv-c", testLog("api", "200", nil))
	if got := summary(allLogs(c, "nef-aef", "other-aef")); got != "nef-aef/inv-a:200,403 other-aef/inv-a:204 nef-aef/inv-c:200" {
		t.Fatalf("past maxEntries: %s", got)
	}
	// An hour after their arrival, the entries leave.
	now = now.Add(30*time.Minute + time.Second)
	if got := summary(allLogs(c, "nef-aef", "other-aef")); got != "nef-aef/inv-c:200" {
		t.Fatalf("past the retention: %s", got)
	}
	c.logs.mu.Lock()
	n := len(c.logs.entries)
	c.logs.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d entries kept", n)
	}
}

// invocations returns the notifications at path as
// "EVENT aef/invoker:result", with "-" for one without eventDetail.
func (r *receiver) invocations(path string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, n := range r.got[path] {
		detail := "-"
		if d := n.EventDetail; d != nil {
			detail = summary(d.InvocationLogs)
		}
		out = append(out, string(n.Events)+" "+detail)
	}
	return out
}

// TestInvocationEvents covers the events of the invocations (TS 29.222
// cl. 5.4.2.2.2): SERVICE_API_INVOCATION_SUCCESS for a result 2xx, FAILURE
// otherwise, one notification by entry, with that entry alone; the AEF sees
// its logs, the API management function those of the AEFs of its provider,
// and the filters of the API invokers, the AEFs and the APIs apply.
func TestInvocationEvents(t *testing.T) {
	c := eventsContext(t, 0)
	r := newReceiver(t, c)
	both := []models.CapifEvent{invocationSuccess, invocationFailure}
	c.CreateSubscription(c.subscriber(SubscriberAef, "nef-aef"), r.subscription("/aef", "4", both...))
	c.CreateSubscription(c.subscriber(SubscriberAef, "other-aef"), r.subscription("/other", "4", both...))
	filtered := r.subscription("/mgmt", "4", both...)
	filtered.EventFilters = []models.CapifEventFilter{
		{ApiInvokerIds: []string{"inv-a"}}, {AefIds: []string{"nef-aef"}, ApiIds: []string{"api-2"}},
	}
	c.CreateSubscription(c.subscriber(SubscriberApiManagement, "nef-mgmt"), filtered)
	c.CreateSubscription(c.subscriber(SubscriberApiManagement, "nef-mgmt"),
		r.subscription("/plain", "0", invocationFailure))

	c.InvocationEvent("nef-aef", "inv-a", testLog("api-1", "200", nil))
	c.InvocationEvent("nef-aef", "inv-b", testLog("api-1", "204", nil))
	c.InvocationEvent("nef-aef", "inv-a", testLog("api-1", "403", nil))
	c.InvocationEvent("nef-aef", "inv-b", testLog("api-2", "500", nil))
	c.InvocationEvent("nef-aef", "inv-b", testLog("api-2", "x", nil))
	c.WaitNotifications()

	check := func(path string, want ...string) {
		t.Helper()
		if got := r.invocations(path); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
	check("/aef", "SERVICE_API_INVOCATION_SUCCESS nef-aef/inv-a:200", "SERVICE_API_INVOCATION_SUCCESS nef-aef/inv-b:204",
		"SERVICE_API_INVOCATION_FAILURE nef-aef/inv-a:403", "SERVICE_API_INVOCATION_FAILURE nef-aef/inv-b:500",
		"SERVICE_API_INVOCATION_FAILURE nef-aef/inv-b:x")
	check("/other")
	check("/mgmt", "SERVICE_API_INVOCATION_SUCCESS nef-aef/inv-a:200", "SERVICE_API_INVOCATION_FAILURE nef-aef/inv-b:500",
		"SERVICE_API_INVOCATION_FAILURE nef-aef/inv-b:x")
	check("/plain", "SERVICE_API_INVOCATION_FAILURE -", "SERVICE_API_INVOCATION_FAILURE -",
		"SERVICE_API_INVOCATION_FAILURE -")
	if len(r.bad) > 0 {
		t.Fatalf("bad requests: %q", r.bad)
	}
}
