package sbi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	ccf_context "github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/context"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/logger"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/util"
	"github.com/free5gc/openapi/models"
)

// API URIs of CAPIF_Logging_API_Invocation_API, on the internal interface,
// and of CAPIF_Auditing_API, on CAPIF-5 (TS 29.222 cl. 8.7.1 and 8.8.1).
const (
	loggingPrefix  = "/api-invocation-logs/v1"
	auditingPrefix = "/logs/v1"
)

// enQueryInvokeLog is the SupportedFeatures of EnQueryInvokeLog, feature 1 of
// CAPIF_Auditing_API (TS 29.222 table 8.8.6-1; TS 29.571 table 5.2.2-1): the
// only feature of the API that the CCF supports.
const enQueryInvokeLog = "1"

var (
	// auditFilters are the query parameters of Query_API_Invocation_Log
	// without a feature (TS 29.222 table 8.8.2.2.3.1-1), in the order in
	// which they are checked.
	auditFilters = []string{
		"aef-id", "api-invoker-id", "time-range-start", "time-range-end", "api-id", "api-name",
		"api-version", "protocol", "operation", "result", "resource-name", "src-interface",
		"dest-interface", "supported-features",
	}
	// auditFeatureParams belong to a feature the CCF does not support:
	// net-slice-info, of SliceBasedAPIExposure.
	auditFeatureParams = []string{"net-slice-info"}
)

// refusalOf returns the ProblemDetails of a refused request.
func refusalOf(c *gin.Context) (*models.ProblemDetails, bool) {
	v, _ := c.Get(util.ProblemKey)
	pd, ok := v.(*models.ProblemDetails)
	return pd, ok
}

// logLoggingRefusal logs each refused Log_API_Invocation, with the reason.
func logLoggingRefusal(c *gin.Context) {
	c.Next()
	if pd, ok := refusalOf(c); ok {
		logger.CapifLog.Warnf("Invocation log of AEF %q refused: %s", c.Param("aefId"), refusalReason(pd))
	}
}

// logAuditRefusal logs each refused Query_API_Invocation_Log, with the
// reason; a query without result is not a refusal.
func logAuditRefusal(c *gin.Context) {
	c.Next()
	if pd, ok := refusalOf(c); ok && pd.Status != http.StatusNotFound {
		logger.CapifLog.Warnf("Query of API invocation logs refused: %s", refusalReason(pd))
	}
}

// HTTPLogInvocation is Log_API_Invocation: POST .../{aefId}/logs (TS 29.222
// cl. 5.8.2.2 and 8.7.2.2.3.1), from the API provider of the AEF, by the NF
// instance of its client certificate (TS 33.122 cl. 6.6). The CCF stores the
// entries (TS 23.222 cl. 8.19.3 step 2), answers 201 with the features of
// both ends, and reports each entry as an event of the invocations.
func (s *Server) HTTPLogInvocation(c *gin.Context) {
	aefId := c.Param("aefId")
	if _, ok := s.aefProvider(c, aefId); !ok {
		return
	}
	var l models.CapifInvocationLog
	if !readJSON(c, &l) {
		return
	}
	if pd := checkInvocationLog(&l, aefId); pd != nil {
		util.WriteProblem(c, pd)
		return
	}
	ctx := s.Context()
	id := ctx.StoreInvocationLog(l)
	logger.CapifLog.Infof("Invocation log %s of AEF %s, API invoker %s: %d entries", id, aefId, l.ApiInvokerId,
		len(l.Logs))
	// The CCF supports no feature of CAPIF_Logging_API_Invocation_API
	// (TS 29.222 table 8.7.6-1).
	l.SupportedFeatures = "0"
	c.Header("Location", s.internalRoot()+loggingPrefix+"/"+url.PathEscape(aefId)+"/logs/"+id)
	util.WriteJSON(c, http.StatusCreated, l)
	// The answer goes before the notifications.
	c.Writer.Flush()
	for _, e := range l.Logs {
		ctx.InvocationEvent(aefId, l.ApiInvokerId, e)
	}
}

// checkInvocationLog checks an InvocationLog of the AEF aefId (TS 29.222
// tables 8.7.4.2.2-1 and 8.7.4.2.3-1): the mandatory attributes, the aefId of
// the URI, and the supportedFeatures, which the POST shall provide.
func checkInvocationLog(l *models.CapifInvocationLog, aefId string) *models.ProblemDetails {
	problem := func(cause, param, reason string) *models.ProblemDetails {
		return util.Problem(http.StatusBadRequest, cause, "", util.Param(param, reason))
	}
	switch {
	case l.AefId == "":
		return problem(util.CauseMandatoryIEMissing, "/aefId", "missing")
	case l.AefId != aefId:
		return problem(util.CauseMandatoryIEIncorrect, "/aefId", "not the aefId of the URI")
	case l.ApiInvokerId == "":
		return problem(util.CauseMandatoryIEMissing, "/apiInvokerId", "missing")
	case len(l.Logs) == 0:
		return problem(util.CauseMandatoryIEMissing, "/logs", "missing")
	case l.SupportedFeatures == "":
		return problem(util.CauseMandatoryIEMissing, "/supportedFeatures", "missing")
	case !supportedFeaturesPattern.MatchString(l.SupportedFeatures):
		return problem(util.CauseMandatoryIEIncorrect, "/supportedFeatures", "not a SupportedFeatures string")
	}
	for i, e := range l.Logs {
		at := fmt.Sprintf("/logs/%d/", i)
		for _, m := range []struct{ name, value string }{
			{"apiId", e.ApiId}, {"apiName", e.ApiName}, {"apiVersion", e.ApiVersion},
			{"resourceName", e.ResourceName}, {"protocol", string(e.Protocol)}, {"result", e.Result},
		} {
			if m.value == "" {
				return problem(util.CauseMandatoryIEMissing, at+m.name, "missing")
			}
		}
		if e.InvocationLatency != nil && *e.InvocationLatency < 0 {
			return problem(util.CauseOptionalIEIncorrect, at+"invocationLatency", "negative")
		}
	}
	return nil
}

// HTTPQueryInvocationLogs is Query_API_Invocation_Log: GET
// .../apiInvocationLogs (TS 29.222 cl. 5.9.2.2 and 8.8.2.2.3.1), from the API
// management function of an API provider, by the NF instance of its client
// certificate (TS 33.122 cl. 6.6), on the logs of the AEFs of that provider.
// The entries that match go in one InvocationLog by AEF and API invoker:
// with EnQueryInvokeLog, all in InvocationLogs; without it, one InvocationLog,
// and 400 when more than one matches. No entry: 404.
func (s *Server) HTTPQueryInvocationLogs(c *gin.Context) {
	p, ok := s.apiManagementClient(c)
	if !ok {
		return
	}
	q, pd := parseAuditQuery(c.Request.URL.Query())
	if pd != nil {
		util.WriteProblem(c, pd)
		return
	}
	aefIds := p.AefIds
	if q.aefId != "" {
		if !slices.Contains(p.AefIds, q.aefId) {
			forbidden(c, "the API exposing function is not of the API provider of the API management function")
			return
		}
		aefIds = []string{q.aefId}
	}
	logs := s.Context().InvocationLogs(aefIds, q.pass)
	entries, invokers := 0, map[string]bool{}
	for _, l := range logs {
		entries += len(l.Logs)
		invokers[l.ApiInvokerId] = true
	}
	logger.CapifLog.Infof("API invocation logs queried by %s: %d entries of %d API invokers", p.ApiManagement.Id,
		entries, len(invokers))
	switch {
	case len(logs) == 0:
		// The InvocationLog and the InvocationLogs have at least one entry
		// (tables 8.7.4.2.2-1 and 8.8.4.2.2-1).
		util.WriteProblem(c, util.Problem(http.StatusNotFound, "", "no API invocation log matches the query"))
	case q.features == enQueryInvokeLog:
		// "The "supportedFeatures" attribute within the InvocationLog data
		// type shall not be provided" (table 8.8.4.2.2-1).
		util.WriteJSON(c, http.StatusOK, models.CapifInvocationLogs{
			MultipleInvocationLogs: logs, SupportedFeatures: enQueryInvokeLog,
		})
	case len(logs) == 1:
		// With supported-features, the features of both ends (TS 29.500
		// cl. 6.6.2).
		l := logs[0]
		l.SupportedFeatures = q.features
		util.WriteJSON(c, http.StatusOK, l)
	default:
		// Table 8.8.4.4.1-1, NOTE: without EnQueryInvokeLog, "only the
		// InvocationLog data type shall be provided".
		util.WriteProblem(c, util.Problem(http.StatusBadRequest, "",
			"the logs of more than one API exposing function and API invoker match: give aef-id and "+
				"api-invoker-id, or EnQueryInvokeLog in supported-features"))
	}
}

// auditQuery is the query of Query_API_Invocation_Log.
type auditQuery struct {
	aefId string
	// features are the features of both ends; "" without supported-features.
	features string
	pass     ccf_context.LogFilter
}

// logAttributes are the query parameters that match an attribute of a Log.
var logAttributes = map[string]func(l *models.CapifLog) string{
	"api-id":        func(l *models.CapifLog) string { return l.ApiId },
	"api-name":      func(l *models.CapifLog) string { return l.ApiName },
	"api-version":   func(l *models.CapifLog) string { return l.ApiVersion },
	"protocol":      func(l *models.CapifLog) string { return string(l.Protocol) },
	"operation":     func(l *models.CapifLog) string { return string(l.Operation) },
	"result":        func(l *models.CapifLog) string { return l.Result },
	"resource-name": func(l *models.CapifLog) string { return l.ResourceName },
}

// parseAuditQuery reads the query parameters of Query_API_Invocation_Log
// (TS 29.222 table 8.8.2.2.3.1-1): 400 INVALID_QUERY_PARAM for one that is
// unknown or of a feature the CCF does not support, as in the discovery;
// 400 OPTIONAL_QUERY_PARAM_INCORRECT for one that is repeated, empty or not
// of its data type.
func parseAuditQuery(values url.Values) (auditQuery, *models.ProblemDetails) {
	var invalid []models.InvalidParam
	for name := range values {
		switch {
		case slices.Contains(auditFilters, name):
		case slices.Contains(auditFeatureParams, name):
			invalid = append(invalid, util.Param(name, "feature not supported"))
		default:
			invalid = append(invalid, util.Param(name, "unknown query parameter"))
		}
	}
	if len(invalid) > 0 {
		slices.SortFunc(invalid, func(a, b models.InvalidParam) int { return strings.Compare(a.Param, b.Param) })
		return auditQuery{}, util.Problem(http.StatusBadRequest, util.CauseInvalidQueryParam, "", invalid...)
	}
	incorrect := func(name, reason string) (auditQuery, *models.ProblemDetails) {
		return auditQuery{}, util.Problem(http.StatusBadRequest, util.CauseOptionalQueryParamIncorrect, "",
			util.Param(name, reason))
	}
	get := map[string]string{}
	for _, name := range auditFilters {
		v, present := values[name]
		switch {
		case !present:
			continue
		case len(v) != 1:
			return incorrect(name, "repeated")
		case v[0] == "" && name != "supported-features":
			return incorrect(name, "empty")
		}
		get[name] = v[0]
	}

	var q auditQuery
	q.aefId = get["aef-id"]
	var start, end *time.Time
	for _, r := range []struct {
		name string
		at   **time.Time
	}{{"time-range-start", &start}, {"time-range-end", &end}} {
		if v, ok := get[r.name]; ok {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return incorrect(r.name, "not a DateTime")
			}
			*r.at = &t
		}
	}
	if start != nil && end != nil && end.Before(*start) {
		return incorrect("time-range-end", "before time-range-start")
	}
	var src, dest *models.CapifInterfaceDescription
	for _, r := range []struct {
		name string
		to   **models.CapifInterfaceDescription
	}{{"src-interface", &src}, {"dest-interface", &dest}} {
		if v, ok := get[r.name]; ok {
			var d models.CapifInterfaceDescription
			if err := json.Unmarshal([]byte(v), &d); err != nil {
				return incorrect(r.name, "not an InterfaceDescription in JSON")
			}
			*r.to = &d
		}
	}
	if v, ok := get["supported-features"]; ok {
		if !supportedFeaturesPattern.MatchString(v) {
			return incorrect("supported-features", "not a SupportedFeatures string")
		}
		q.features = auditFeatures(v)
	}
	invoker, byInvoker := get["api-invoker-id"]
	q.pass = func(_, invokerId string, at time.Time, l *models.CapifLog) bool {
		if (byInvoker && invoker != invokerId) || (start != nil && at.Before(*start)) ||
			(end != nil && at.After(*end)) {
			return false
		}
		for name, attr := range logAttributes {
			if v, ok := get[name]; ok && v != attr(l) {
				return false
			}
		}
		return matchInterface(src, l.SrcInterface) && matchInterface(dest, l.DestInterface)
	}
	return q, nil
}

// auditFeatures returns the features of CAPIF_Auditing_API that both ends
// support: EnQueryInvokeLog, feature 1, the bit of value 1 of the last
// character (TS 29.571 table 5.2.2-1).
func auditFeatures(requested string) string {
	if requested != "" {
		if v, err := strconv.ParseUint(requested[len(requested)-1:], 16, 8); err == nil && v&1 != 0 {
			return enQueryInvokeLog
		}
	}
	return "0"
}

// matchInterface tells whether an InterfaceDescription of a Log has each
// attribute that the filter has.
func matchInterface(want, got *models.CapifInterfaceDescription) bool {
	if want == nil {
		return true
	}
	var g models.CapifInterfaceDescription
	if got != nil {
		g = *got
	}
	return (want.Ipv4Addr == "" || want.Ipv4Addr == g.Ipv4Addr) &&
		(want.Ipv6Addr == "" || want.Ipv6Addr == g.Ipv6Addr) &&
		(want.Fqdn == "" || strings.EqualFold(want.Fqdn, g.Fqdn)) &&
		(want.Port == 0 || want.Port == g.Port) &&
		(want.ApiPrefix == "" || want.ApiPrefix == g.ApiPrefix) &&
		(want.SecurityMethods == nil || slices.Equal(want.SecurityMethods, g.SecurityMethods))
}
