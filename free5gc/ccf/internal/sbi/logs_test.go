package sbi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	ccf_context "github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/context"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/pkg/factory"
	"github.com/free5gc/openapi/capif/Auditing"
	"github.com/free5gc/openapi/capif/LoggingAPIInvocation"
	"github.com/free5gc/openapi/models"
)

const testOtherMgmtId = "c41f0b8e-2a77-4d5b-8f0e-6b9a3d1e7c25"

// akmaLog is an entry of the log of a K_AF request of the NEF.
func akmaLog(result string, at time.Time, protocol models.CapifProtocol, src string) models.CapifLog {
	latency := int32(12)
	return models.CapifLog{
		ApiId: "api-1", ApiName: "3gpp-akma", ApiVersion: "v1", ResourceName: "retrieve",
		Uri: "https://nef.example:8000/3gpp-akma/v1/retrieve", Protocol: protocol,
		Operation: models.CapifOperation_POST, Result: result, InvocationTime: &at, InvocationLatency: &latency,
		InputParameters: map[string]any{"afId": testAfId, "aKId": "rid0.x@example", "anonInd": false},
		SrcInterface:    &models.CapifInterfaceDescription{Ipv4Addr: src, Port: 40000},
		DestInterface:   &models.CapifInterfaceDescription{Fqdn: "nef.example", Port: 8000},
	}
}

func loggingClient(base string) *LoggingAPIInvocation.APIClient {
	cfg := LoggingAPIInvocation.NewConfiguration()
	cfg.SetBasePath(base)
	cfg.SetHTTPClient(&http.Client{})
	return LoggingAPIInvocation.NewAPIClient(cfg)
}

func auditingClient(base string) *Auditing.APIClient {
	cfg := Auditing.NewConfiguration()
	cfg.SetBasePath(base)
	cfg.SetHTTPClient(&http.Client{})
	return Auditing.NewAPIClient(cfg)
}

// withOtherProvider adds a second API provider, with the AEF other-aef and an
// API management function.
func (tc *testCCF) withOtherProvider() {
	conf := tc.server.Config().Configuration
	conf.Providers = append(conf.Providers, factory.Provider{
		Name: "other", ApfId: "other-apf", AefIds: []string{"other-aef"}, NfInstanceId: testOtherId,
		ApiManagement: &factory.ApiManagement{Id: "other-mgmt", NfInstanceId: testOtherMgmtId},
	})
}

// TestLogInvocation covers Log_API_Invocation (TS 29.222 cl. 5.8.2.2 and
// 8.7.2.2.3.1): from the API provider of the AEF only, the checks of
// InvocationLog and Log (tables 8.7.4.2.2-1 and 8.7.4.2.3-1), and the 201
// with Location and the features of both ends.
func TestLogInvocation(t *testing.T) {
	logs := captureLog(t)
	tc := newTestCCF(t)
	tc.server.Config().Configuration.Providers[0].NfInstanceId = testNefId
	tc.withOtherProvider()
	ctx := context.Background()
	nef := tc.internalAs(t, peerState(t, testNefId))
	at := time.Now().Add(-time.Second).UTC()
	l := models.CapifInvocationLog{
		AefId: "nef-aef", ApiInvokerId: "inv-a", SupportedFeatures: "1",
		Logs: []models.CapifLog{
			akmaLog("200", at, models.CapifProtocol_HTTP_2, "192.0.2.10"),
			akmaLog("403", at, models.CapifProtocol_HTTP_2, "192.0.2.10"),
		},
	}
	rsp, err := loggingClient(nef).LogsCollectionApi.CreateLogEntServAPIInv(ctx, "nef-aef", &l)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	id := path.Base(rsp.Location)
	if u, err := uuid.Parse(id); err != nil || u.Version() != 4 ||
		rsp.Location != tc.server.internalRoot()+"/api-invocation-logs/v1/nef-aef/logs/"+id {
		t.Fatalf("Location %q", rsp.Location)
	}
	if got := rsp.InvocationLog; got.SupportedFeatures != "0" || got.ApiInvokerId != "inv-a" || len(got.Logs) != 2 ||
		got.Logs[1].Result != "403" || got.Logs[0].SrcInterface == nil || got.Logs[0].InputParameters == nil {
		t.Fatalf("POST: %+v", got)
	}
	stored := tc.ctx.InvocationLogs([]string{"nef-aef"}, func(string, string, time.Time, *models.CapifLog) bool {
		return true
	})
	if len(stored) != 1 || len(stored[0].Logs) != 2 || !stored[0].Logs[0].InvocationTime.Equal(at) {
		t.Fatalf("stored: %+v", stored)
	}

	// Only the API provider of the AEF.
	for name, c := range map[string]struct{ base, aefId string }{
		"another API provider": {tc.internalAs(t, peerState(t, testOtherId)), "nef-aef"},
		"an unknown AEF":       {nef, "unknown-aef"},
	} {
		other := l
		other.AefId = c.aefId
		_, err = loggingClient(c.base).LogsCollectionApi.CreateLogEntServAPIInv(ctx, c.aefId, &other)
		if code, apiErr := status(t, err); code != http.StatusForbidden || problem(t, apiErr).Cause != "" {
			t.Errorf("%s: %d %s", name, code, apiErr.RawBody)
		}
	}

	uri := nef + "/api-invocation-logs/v1/nef-aef/logs"
	entry := map[string]any{
		"apiId": "api-1", "apiName": "3gpp-akma", "apiVersion": "v1", "resourceName": "retrieve",
		"protocol": "HTTP_1_1", "result": "200",
	}
	body := func(change func(log, e map[string]any)) string {
		e := maps.Clone(entry)
		log := map[string]any{"aefId": "nef-aef", "apiInvokerId": "inv-a", "supportedFeatures": "0"}
		change(log, e)
		if _, ok := log["logs"]; !ok {
			log["logs"] = []any{e}
		}
		b, _ := json.Marshal(log)
		return string(b)
	}
	type refusal struct {
		name, body   string
		status       int
		cause, param string
	}
	cases := []refusal{
		{"no aefId", body(func(l, _ map[string]any) { delete(l, "aefId") }), 400, "MANDATORY_IE_MISSING", "/aefId"},
		{"another aefId", body(func(l, _ map[string]any) { l["aefId"] = "other-aef" }),
			400, "MANDATORY_IE_INCORRECT", "/aefId"},
		{"no apiInvokerId", body(func(l, _ map[string]any) { delete(l, "apiInvokerId") }),
			400, "MANDATORY_IE_MISSING", "/apiInvokerId"},
		{"no entry", body(func(l, _ map[string]any) { l["logs"] = []any{} }), 400, "MANDATORY_IE_MISSING", "/logs"},
		{"no supportedFeatures", body(func(l, _ map[string]any) { delete(l, "supportedFeatures") }),
			400, "MANDATORY_IE_MISSING", "/supportedFeatures"},
		{"bad supportedFeatures", body(func(l, _ map[string]any) { l["supportedFeatures"] = "x" }),
			400, "MANDATORY_IE_INCORRECT", "/supportedFeatures"},
		{"negative latency", body(func(_, e map[string]any) { e["invocationLatency"] = -1 }),
			400, "OPTIONAL_IE_INCORRECT", "/logs/0/invocationLatency"},
		{"latency as text", body(func(_, e map[string]any) { e["invocationLatency"] = "12" }),
			400, "INVALID_MSG_FORMAT", ""},
		{"second entry without result", body(func(l, e map[string]any) {
			second := maps.Clone(e)
			delete(second, "result")
			l["logs"] = []any{e, second}
		}), 400, "MANDATORY_IE_MISSING", "/logs/1/result"},
		{"not JSON", `{"aefId":`, 400, "INVALID_MSG_FORMAT", ""},
	}
	for _, name := range []string{"apiId", "apiName", "apiVersion", "resourceName", "protocol", "result"} {
		cases = append(cases, refusal{"no " + name, body(func(_, e map[string]any) { delete(e, name) }),
			400, "MANDATORY_IE_MISSING", "/logs/0/" + name})
	}
	for _, c := range cases {
		code, rsp := send(t, &http.Client{}, http.MethodPost, uri, "application/json", c.body)
		pd := problemOf(t, rsp)
		param := ""
		if len(pd.InvalidParams) > 0 {
			param = pd.InvalidParams[0].Param
		}
		if code != c.status || pd.Cause != c.cause || param != c.param {
			t.Errorf("%s: %d %s", c.name, code, rsp)
		}
	}
	if code, _ := send(t, &http.Client{}, http.MethodPost, uri, "text/plain", body(func(_, _ map[string]any) {})); code != 415 {
		t.Errorf("text/plain: %d", code)
	}
	logs.expect(t,
		"Invocation log "+id+" of AEF nef-aef, API invoker inv-a: 2 entries",
		`Invocation log of AEF "nef-aef" refused: 403, the client certificate is of another API provider`,
		`Invocation log of AEF "nef-aef" refused: 400, MANDATORY_IE_MISSING, /logs/1/result: missing`)
}

// TestLogInvocationEvents covers the notifications of the entries of a log
// (TS 29.222 cl. 5.4.2.2.2) to the AEF and to the API management function of
// its provider: one by entry, with an InvocationLog of that entry alone.
func TestLogInvocationEvents(t *testing.T) {
	tc := newTestCCF(t)
	tc.withCapif5()
	r := newEventReceiver(t, nil, nil)
	r.trust(tc, ccf_context.SubscriberAef, ccf_context.SubscriberApiManagement)
	both := []models.CapifEvent{
		models.CapifEvent_SERVICE_API_INVOCATION_SUCCESS, models.CapifEvent_SERVICE_API_INVOCATION_FAILURE,
	}
	if _, err := subscribe(tc.internal.URL, &http.Client{}, "nef-aef", newSubscription(r.url("/aef"), "4", both...)); err != nil {
		t.Fatal(err)
	}
	if _, err := subscribe(tc.capif5As(t, peerState(t, testMgmtId)), &http.Client{}, "nef-mgmt",
		newSubscription(r.url("/mgmt"), "4", both...)); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	l := models.CapifInvocationLog{
		AefId: "nef-aef", ApiInvokerId: "inv-a", SupportedFeatures: "0",
		Logs: []models.CapifLog{
			akmaLog("200", at, models.CapifProtocol_HTTP_2, "192.0.2.10"),
			akmaLog("403", at, models.CapifProtocol_HTTP_2, "192.0.2.10"),
		},
	}
	if _, err := loggingClient(tc.internal.URL).LogsCollectionApi.CreateLogEntServAPIInv(context.Background(),
		"nef-aef", &l); err != nil {
		t.Fatal(err)
	}
	tc.ctx.WaitNotifications()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range []string{"/aef", "/mgmt"} {
		got := r.got[p]
		if len(got) != 2 || got[0].Events != both[0] || got[1].Events != both[1] {
			t.Fatalf("%s: %+v", p, got)
		}
		for i, n := range got {
			d := n.EventDetail
			if d == nil || len(d.InvocationLogs) != 1 || len(d.InvocationLogs[0].Logs) != 1 ||
				d.InvocationLogs[0].ApiInvokerId != "inv-a" || d.InvocationLogs[0].AefId != "nef-aef" ||
				d.InvocationLogs[0].SupportedFeatures != "" || d.InvocationLogs[0].Logs[0].Result != l.Logs[i].Result {
				t.Fatalf("%s: eventDetail %+v", p, d)
			}
		}
	}
}

// TestQueryInvocationLogs covers Query_API_Invocation_Log (TS 29.222
// cl. 5.9.2.2 and 8.8.2.2.3.1): the API management function sees the logs of
// the AEFs of its provider; the query parameters of table 8.8.2.2.3.1-1; the
// result by AEF and API invoker, in InvocationLogs with EnQueryInvokeLog and
// in one InvocationLog without it (table 8.8.4.4.1-1).
func TestQueryInvocationLogs(t *testing.T) {
	logs := captureLog(t)
	tc := newTestCCF(t)
	tc.withCapif5()
	tc.withOtherProvider()
	base := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	t1, t2, t3 := base.Add(time.Minute), base.Add(2*time.Minute), base.Add(3*time.Minute)
	store := func(aefId, invokerId string, entries ...models.CapifLog) {
		tc.ctx.StoreInvocationLog(models.CapifInvocationLog{AefId: aefId, ApiInvokerId: invokerId, Logs: entries})
	}
	store("nef-aef", "inv-a", akmaLog("200", t2, models.CapifProtocol_HTTP_2, "192.0.2.10"),
		akmaLog("403", t1, models.CapifProtocol_HTTP_2, "192.0.2.10"))
	store("nef-aef", "inv-b", akmaLog("200", t3, models.CapifProtocol_HTTP_1_1, "192.0.2.11"))
	store("other-aef", "inv-a", akmaLog("200", t3, models.CapifProtocol_HTTP_1_1, "192.0.2.10"))

	ctx := context.Background()
	mgmt := tc.capif5As(t, peerState(t, testMgmtId))
	audit := auditingClient(mgmt).AllServiceAPIInvocationLogsApi
	byInvoker := &Auditing.GetAPIInvLogsRequest{
		ApiInvokerId: ptr("inv-a"), TimeRangeStart: &base, TimeRangeEnd: &t3, SupportedFeatures: ptr("1"),
	}
	rsp, err := audit.GetAPIInvLogs(ctx, byInvoker)
	if err != nil {
		t.Fatalf("with EnQueryInvokeLog: %v", err)
	}
	if m := rsp.InvocationLogsRetrieveRes.InvocationLogs; m == nil || m.SupportedFeatures != "1" ||
		len(m.MultipleInvocationLogs) != 1 || m.MultipleInvocationLogs[0].SupportedFeatures != "" ||
		len(m.MultipleInvocationLogs[0].Logs) != 2 || m.MultipleInvocationLogs[0].Logs[0].Result != "403" ||
		m.MultipleInvocationLogs[0].Logs[1].Result != "200" {
		t.Fatalf("with EnQueryInvokeLog: %+v", rsp.InvocationLogsRetrieveRes)
	}
	byInvoker.SupportedFeatures = nil
	rsp, err = audit.GetAPIInvLogs(ctx, byInvoker)
	if err != nil {
		t.Fatalf("without the feature: %v", err)
	}
	if one := rsp.InvocationLogsRetrieveRes.InvocationLog; one == nil || one.ApiInvokerId != "inv-a" ||
		one.AefId != "nef-aef" || len(one.Logs) != 2 || one.SupportedFeatures != "" {
		t.Fatalf("without the feature: %+v", rsp.InvocationLogsRetrieveRes)
	}

	query := func(q url.Values) (int, []byte) {
		t.Helper()
		return send(t, &http.Client{}, http.MethodGet, mgmt+"/logs/v1/apiInvocationLogs?"+q.Encode(), "", "")
	}
	// summary writes an answer 200 as "aef/invoker:result,result ...".
	summary := func(body []byte) string {
		var res models.CapifInvocationLogsRetrieveRes
		if err := json.Unmarshal(body, &res); err != nil {
			return "not InvocationLogsRetrieveRes: " + string(body)
		}
		list := []models.CapifInvocationLog{}
		switch {
		case res.InvocationLog != nil:
			list = append(list, *res.InvocationLog)
		default:
			list = res.InvocationLogs.MultipleInvocationLogs
		}
		var out []string
		for _, l := range list {
			results := make([]string, len(l.Logs))
			for i, e := range l.Logs {
				results[i] = e.Result
			}
			out = append(out, l.AefId+"/"+l.ApiInvokerId+":"+strings.Join(results, ","))
		}
		return strings.Join(out, " ")
	}
	at := func(v time.Time) string { return v.Format(time.RFC3339) }
	for _, c := range []struct {
		name  string
		query url.Values
		want  string
	}{
		{"all, with the feature", url.Values{"supported-features": {"1"}},
			"nef-aef/inv-a:403,200 nef-aef/inv-b:200"},
		{"result", url.Values{"result": {"403"}}, "nef-aef/inv-a:403"},
		{"protocol", url.Values{"protocol": {"HTTP_1_1"}}, "nef-aef/inv-b:200"},
		{"operation, AEF and API invoker", url.Values{"operation": {"POST"}, "aef-id": {"nef-aef"},
			"api-invoker-id": {"inv-b"}}, "nef-aef/inv-b:200"},
		{"API", url.Values{"api-id": {"api-1"}, "api-name": {"3gpp-akma"}, "api-version": {"v1"},
			"resource-name": {"retrieve"}, "api-invoker-id": {"inv-a"}}, "nef-aef/inv-a:403,200"},
		{"time range", url.Values{"time-range-start": {at(t2)}, "time-range-end": {at(t3)},
			"supported-features": {"F1"}}, "nef-aef/inv-a:200 nef-aef/inv-b:200"},
		{"src-interface", url.Values{"src-interface": {`{"ipv4Addr":"192.0.2.11"}`}}, "nef-aef/inv-b:200"},
		{"dest-interface", url.Values{"dest-interface": {`{"fqdn":"NEF.example","port":8000}`},
			"api-invoker-id": {"inv-b"}}, "nef-aef/inv-b:200"},
	} {
		code, body := query(c.query)
		if got := summary(body); code != http.StatusOK || got != c.want {
			t.Errorf("%s: %d %s, want %s", c.name, code, got, c.want)
		}
	}
	// With supported-features, the features of both ends in the
	// InvocationLog; with EnQueryInvokeLog, none inside InvocationLogs.
	if code, body := query(url.Values{"supported-features": {"0"}, "api-invoker-id": {"inv-b"}}); code != 200 ||
		!strings.Contains(string(body), `"supportedFeatures":"0"`) {
		t.Errorf("supported-features 0: %d %s", code, body)
	}
	if _, body := query(url.Values{"supported-features": {"1"}}); strings.Count(string(body), "supportedFeatures") != 1 {
		t.Errorf("supportedFeatures inside InvocationLogs: %s", body)
	}

	for _, c := range []struct {
		name   string
		query  url.Values
		status int
		cause  string
		param  string
	}{
		{"more than one pair without the feature", url.Values{}, 400, "", ""},
		{"no entry", url.Values{"api-invoker-id": {"unknown"}}, 404, "", ""},
		{"no entry after", url.Values{"time-range-start": {at(t3.Add(time.Second))}}, 404, "", ""},
		{"no interface", url.Values{"dest-interface": {`{"port":9}`}}, 404, "", ""},
		{"the AEF of another provider", url.Values{"aef-id": {"other-aef"}}, 403, "", ""},
		{"net-slice-info", url.Values{"net-slice-info": {`[{"snssai":{"sst":1}}]`}}, 400, "INVALID_QUERY_PARAM",
			"net-slice-info"},
		{"unknown", url.Values{"aef-ids": {"nef-aef"}}, 400, "INVALID_QUERY_PARAM", "aef-ids"},
		{"bad time", url.Values{"time-range-start": {"yesterday"}}, 400, "OPTIONAL_QUERY_PARAM_INCORRECT",
			"time-range-start"},
		{"end before start", url.Values{"time-range-start": {at(t2)}, "time-range-end": {at(t1)}}, 400,
			"OPTIONAL_QUERY_PARAM_INCORRECT", "time-range-end"},
		{"interface not an object", url.Values{"src-interface": {"1"}}, 400, "OPTIONAL_QUERY_PARAM_INCORRECT",
			"src-interface"},
		{"bad features", url.Values{"supported-features": {"g"}}, 400, "OPTIONAL_QUERY_PARAM_INCORRECT",
			"supported-features"},
		{"repeated", url.Values{"aef-id": {"nef-aef", "nef-aef"}}, 400, "OPTIONAL_QUERY_PARAM_INCORRECT", "aef-id"},
		{"empty", url.Values{"api-id": {""}}, 400, "OPTIONAL_QUERY_PARAM_INCORRECT", "api-id"},
	} {
		code, body := query(c.query)
		pd := problemOf(t, body)
		param := ""
		if len(pd.InvalidParams) > 0 {
			param = pd.InvalidParams[0].Param
		}
		if code != c.status || pd.Cause != c.cause || param != c.param {
			t.Errorf("%s: %d %s", c.name, code, body)
		}
	}

	// The API management function of another provider sees its logs only;
	// any other client is refused.
	rsp, err = auditingClient(tc.capif5As(t, peerState(t, testOtherMgmtId))).AllServiceAPIInvocationLogsApi.
		GetAPIInvLogs(ctx, &Auditing.GetAPIInvLogsRequest{})
	if err != nil {
		t.Fatalf("other-mgmt: %v", err)
	}
	if one := rsp.InvocationLogsRetrieveRes.InvocationLog; one == nil || one.AefId != "other-aef" {
		t.Fatalf("other-mgmt: %+v", rsp.InvocationLogsRetrieveRes)
	}
	for name, state := range map[string]*tls.ConnectionState{
		"the NEF":               peerState(t, testNefId),
		"without a certificate": nil,
	} {
		_, err = auditingClient(tc.capif5As(t, state)).AllServiceAPIInvocationLogsApi.GetAPIInvLogs(ctx,
			&Auditing.GetAPIInvLogsRequest{})
		if code, apiErr := status(t, err); code != http.StatusForbidden || problem(t, apiErr).Cause != "" {
			t.Errorf("%s: %d %s", name, code, apiErr.RawBody)
		}
	}
	logs.expect(t,
		"API invocation logs queried by nef-mgmt: 2 entries of 1 API invokers",
		"API invocation logs queried by nef-mgmt: 3 entries of 2 API invokers",
		"API invocation logs queried by other-mgmt: 1 entries of 1 API invokers",
		"Query of API invocation logs refused: 400, INVALID_QUERY_PARAM, net-slice-info: feature not supported",
		"Query of API invocation logs refused: 403, the API exposing function is not of the API provider of "+
			"the API management function",
		"Query of API invocation logs refused: 403, the client certificate is of no API management function")
	if strings.Contains(logs.String(), "refused: 404") {
		t.Error("a query without result logged as refused")
	}
}
