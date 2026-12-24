package sbi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	ccf_context "github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/context"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/logger"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/util"
	"github.com/free5gc/openapi/models"
	"github.com/free5gc/openapi/sbitls"
)

// eventsPrefix is CAPIF_Events_API (TS 29.222 table 5.1-2), on the three
// interfaces of the CCF, each with its subscribers.
const eventsPrefix = "/capif-events/v1"

// eventsAPI serves CAPIF_Events_API on one interface.
type eventsAPI struct {
	s    *Server
	kind ccf_context.SubscriberKind
	root func() string
}

// addEventRoutes adds the resources of CAPIF_Events_API (TS 29.222
// cl. 8.3.2) to the router of an interface.
func (s *Server) addEventRoutes(router *gin.Engine, kind ccf_context.SubscriberKind, root func() string) {
	api := &eventsAPI{s: s, kind: kind, root: root}
	group := router.Group(eventsPrefix+"/:subscriberId/subscriptions", logEventRefusal)
	group.POST("", checkContentLength, api.create)
	group.PUT("/:subscriptionId", checkContentLength, api.update)
	group.PATCH("/:subscriptionId", checkContentLength, api.modify)
	group.DELETE("/:subscriptionId", api.delete)
}

// logEventRefusal logs each refused request, with the reason.
func logEventRefusal(c *gin.Context) {
	c.Next()
	v, _ := c.Get(util.ProblemKey)
	pd, ok := v.(*models.ProblemDetails)
	if !ok {
		return
	}
	what := fmt.Sprintf("Event subscription of %q", c.Param("subscriberId"))
	if id := c.Param("subscriptionId"); id != "" {
		what = fmt.Sprintf("%s of event subscription %q of %q", c.Request.Method, id, c.Param("subscriberId"))
	}
	logger.CapifLog.Warnf("%s refused: %s", what, refusalReason(pd))
}

// refusalReason is the reason of a refusal for the log: the status, the
// cause, the invalid parameters and the detail.
func refusalReason(pd *models.ProblemDetails) string {
	reason := []string{strconv.Itoa(int(pd.Status))}
	if pd.Cause != "" {
		reason = append(reason, pd.Cause)
	}
	for _, p := range pd.InvalidParams {
		reason = append(reason, p.Param+": "+p.Reason)
	}
	if pd.Detail != "" {
		reason = append(reason, pd.Detail)
	}
	return strings.Join(reason, ", ")
}

func forbidden(c *gin.Context, detail string) {
	util.WriteProblem(c, util.Problem(http.StatusForbidden, "", detail))
}

// subscriber answers 403 unless the client is the {subscriberId} of its
// interface (TS 29.222 cl. 5.4.2.2.2 step 1): on CAPIF-1e, the API invoker of
// the client certificate; on CAPIF-3, an AEF of the API provider of the
// client certificate; on CAPIF-5, the API management function of the NF
// instance of the client certificate (TS 33.122 cl. 6.3.1.1 and 6.6).
func (a *eventsAPI) subscriber(c *gin.Context) (ccf_context.Subscriber, bool) {
	id := c.Param("subscriberId")
	sub := ccf_context.Subscriber{Kind: a.kind, Id: id}
	switch a.kind {
	case ccf_context.SubscriberInvoker:
		if !requireInvoker(c, id) {
			return sub, false
		}
		inv, ok := a.s.Context().Invoker(id)
		if !ok {
			forbidden(c, "unknown API invoker")
			return sub, false
		}
		profile, _ := a.s.Config().Profile(inv.Profile)
		sub.Apis = profile.Apis
	case ccf_context.SubscriberAef:
		p, ok := a.s.aefProvider(c, id)
		if !ok {
			return sub, false
		}
		sub.Provider = p
	case ccf_context.SubscriberApiManagement:
		p, ok := a.s.Config().ProviderOfApiManagement(id)
		if !ok {
			forbidden(c, "unknown API management function")
			return sub, false
		}
		cert := sbitls.PeerCertificate(c.Request.TLS)
		if cert == nil {
			forbidden(c, "the client certificate of the API management function is required")
			return sub, false
		}
		if nf, err := sbitls.NfInstanceId(cert); err != nil || !strings.EqualFold(nf, p.ApiManagement.NfInstanceId) {
			forbidden(c, "the client certificate is of another NF instance")
			return sub, false
		}
		sub.Provider = p
	}
	return sub, true
}

// eventFeatures returns the features of CAPIF_Events_API that both ends
// support: the CCF supports only Enhanced_event_report, feature 3, the bit of
// value 4 of the last character (TS 29.571 table 5.2.2-1).
func eventFeatures(requested string) string {
	if requested != "" {
		if v, err := strconv.ParseUint(requested[len(requested)-1:], 16, 8); err == nil && v&4 != 0 {
			return ccf_context.EnhancedEventReport
		}
	}
	return "0"
}

// checkSubscription checks an EventSubscription (TS 29.222 tables
// 8.3.4.2.2-1 and 8.3.4.2.5-1) for the features of the subscription, and
// returns its representation: the eventFilters and the eventReq only with
// Enhanced_event_report, the eventReq with the attributes that CAPIF uses
// (table 8.3.4.1-2), and no attribute of a feature the CCF does not support
// (TS 29.500 cl. 6.6.2).
func checkSubscription(c *gin.Context, sub ccf_context.Subscriber, req models.CapifEventSubscription,
	features string, now time.Time,
) (models.CapifEventSubscription, *models.ProblemDetails) {
	problem := func(cause, param, reason string) *models.ProblemDetails {
		return util.Problem(http.StatusBadRequest, cause, "", util.Param(param, reason))
	}
	if len(req.Events) == 0 {
		return req, problem(util.CauseMandatoryIEMissing, "/events", "missing")
	}
	for i, e := range req.Events {
		if !ccf_context.Detected(e) {
			return req, problem(util.CauseMandatoryIEIncorrect, fmt.Sprintf("/events/%d", i),
				"not an event that the CCF detects")
		}
	}
	for _, e := range req.Events {
		if !ccf_context.MaySubscribe(sub.Kind, e) {
			return req, util.Problem(http.StatusForbidden, "", "the subscriber may not subscribe to "+string(e))
		}
	}
	switch {
	case req.NotificationDestination == "":
		return req, problem(util.CauseMandatoryIEMissing, "/notificationDestination", "missing")
	case !isHTTPSURI(req.NotificationDestination):
		return req, problem(util.CauseMandatoryIEIncorrect, "/notificationDestination", "not an absolute https URI")
	}
	if sub.Kind == ccf_context.SubscriberInvoker {
		// The CCF checks the API invoker as an HTTPS server by the host of
		// the URI, in the certificate of the API invoker.
		dest, _ := url.Parse(req.NotificationDestination)
		if cert := sbitls.PeerCertificate(c.Request.TLS); cert == nil || cert.VerifyHostname(dest.Hostname()) != nil {
			return req, problem(util.CauseMandatoryIEIncorrect, "/notificationDestination",
				"the host is not in the certificate of the API invoker")
		}
	}

	rep := models.CapifEventSubscription{
		Events:                  req.Events,
		NotificationDestination: req.NotificationDestination,
		SupportedFeatures:       features,
	}
	if features != ccf_context.EnhancedEventReport {
		return rep, nil
	}
	if req.EventFilters != nil {
		if len(req.EventFilters) != len(req.Events) {
			return req, problem(util.CauseOptionalIEIncorrect, "/eventFilters", "not one filter for each event")
		}
		for i, f := range req.EventFilters {
			at := fmt.Sprintf("/eventFilters/%d/", i)
			for _, l := range []struct {
				name string
				ids  []string
			}{{"apiIds", f.ApiIds}, {"apiInvokerIds", f.ApiInvokerIds}, {"aefIds", f.AefIds}} {
				if l.ids != nil && len(l.ids) == 0 {
					return req, problem(util.CauseOptionalIEIncorrect, at+l.name, "empty")
				}
			}
			if name := ccf_context.FilterNotFor(req.Events[i], f); name != "" {
				return req, problem(util.CauseOptionalIEIncorrect, at+name, "not a filter of "+string(req.Events[i]))
			}
		}
		rep.EventFilters = req.EventFilters
	}
	if r := req.EventReq; r != nil {
		switch r.NotifMethod {
		case "", models.SmfEventExposureNotificationMethod_ON_EVENT_DETECTION,
			models.SmfEventExposureNotificationMethod_ONE_TIME, models.SmfEventExposureNotificationMethod_PERIODIC:
		default:
			return req, problem(util.CauseOptionalIEIncorrect, "/eventReq/notifMethod", "unknown notification method")
		}
		switch {
		case r.MaxReportNbr < 0:
			return req, problem(util.CauseOptionalIEIncorrect, "/eventReq/maxReportNbr", "negative")
		case r.RepPeriod < 0:
			return req, problem(util.CauseOptionalIEIncorrect, "/eventReq/repPeriod", "negative")
		case r.NotifMethod == models.SmfEventExposureNotificationMethod_PERIODIC && r.RepPeriod == 0:
			return req, problem(util.CauseMandatoryIEMissing, "/eventReq/repPeriod", "missing with PERIODIC")
		case r.MonDur != nil && !r.MonDur.After(now):
			return req, problem(util.CauseOptionalIEIncorrect, "/eventReq/monDur", "not in the future")
		}
		rep.EventReq = &models.ReportingInformation{
			ImmRep:       r.ImmRep,
			NotifMethod:  r.NotifMethod,
			MaxReportNbr: r.MaxReportNbr,
			MonDur:       r.MonDur,
			RepPeriod:    r.RepPeriod,
		}
	}
	return rep, nil
}

func (a *eventsAPI) location(subscriberId, id string) string {
	return a.root() + eventsPrefix + "/" + url.PathEscape(subscriberId) + "/subscriptions/" + id
}

func subscriptionNotFound(c *gin.Context) {
	util.WriteProblem(c, util.Problem(http.StatusNotFound, util.CauseSubscriptionNotFound, ""))
}

// create is Subscribe_Event: POST .../{subscriberId}/subscriptions
// (TS 29.222 cl. 5.4.2.2 and 8.3.2.2.3.1). The supportedFeatures is
// mandatory (table 8.3.4.2.2-1, NOTE); the answer carries the features of
// both ends.
func (a *eventsAPI) create(c *gin.Context) {
	sub, ok := a.subscriber(c)
	if !ok {
		return
	}
	var req models.CapifEventSubscription
	if !readJSON(c, &req) {
		return
	}
	switch {
	case req.SupportedFeatures == "":
		util.WriteProblem(c, util.Problem(http.StatusBadRequest, util.CauseMandatoryIEMissing, "",
			util.Param("/supportedFeatures", "missing")))
		return
	case !supportedFeaturesPattern.MatchString(req.SupportedFeatures):
		util.WriteProblem(c, util.Problem(http.StatusBadRequest, util.CauseMandatoryIEIncorrect, "",
			util.Param("/supportedFeatures", "not a SupportedFeatures string")))
		return
	}
	ctx := a.s.Context()
	rep, pd := checkSubscription(c, sub, req, eventFeatures(req.SupportedFeatures), ctx.Now())
	if pd != nil {
		util.WriteProblem(c, pd)
		return
	}
	body, err := json.Marshal(rep)
	if err != nil {
		util.WriteProblem(c, util.Problem(http.StatusInternalServerError, util.CauseSystemFailure, ""))
		return
	}
	id := ctx.CreateSubscription(sub, rep)
	c.Header("Location", a.location(sub.Id, id))
	c.Header("Content-Length", strconv.Itoa(len(body)))
	c.Data(http.StatusCreated, "application/json", body)
	// The answer goes before the immediate report.
	c.Writer.Flush()
	ctx.ImmediateReport(id)
}

// update is Update_Event_Subscription by PUT: PUT .../{subscriberId}/
// subscriptions/{subscriptionId} (TS 29.222 cl. 5.4.2.5 and 8.3.2.3.3.2).
// The features stay those negotiated at the creation (TS 29.500 cl. 6.6.2).
func (a *eventsAPI) update(c *gin.Context) {
	sub, ok := a.subscriber(c)
	if !ok {
		return
	}
	ctx := a.s.Context()
	id := c.Param("subscriptionId")
	current, ok := ctx.Subscription(sub.Kind, sub.Id, id)
	if !ok {
		subscriptionNotFound(c)
		return
	}
	var req models.CapifEventSubscription
	if !readJSON(c, &req) {
		return
	}
	a.replace(c, sub, id, req, current.SupportedFeatures)
}

// replace checks and stores the new representation of a subscription.
func (a *eventsAPI) replace(c *gin.Context, sub ccf_context.Subscriber, id string,
	req models.CapifEventSubscription, features string,
) {
	ctx := a.s.Context()
	rep, pd := checkSubscription(c, sub, req, features, ctx.Now())
	if pd != nil {
		util.WriteProblem(c, pd)
		return
	}
	if !ctx.UpdateSubscription(sub.Kind, sub.Id, id, rep) {
		subscriptionNotFound(c)
		return
	}
	util.WriteJSON(c, http.StatusOK, rep)
}

// patchable are the attributes of EventSubscriptionPatch (TS 29.222
// table 8.3.4.2.5-1).
var patchable = []string{"events", "eventFilters", "eventReq", "notificationDestination"}

// mergePatch applies a JSON merge patch to target (RFC 7396 cl. 2).
func mergePatch(target, patch any) any {
	p, ok := patch.(map[string]any)
	if !ok {
		return patch
	}
	t, ok := target.(map[string]any)
	if !ok {
		t = map[string]any{}
	}
	for k, v := range p {
		if v == nil {
			delete(t, k)
		} else {
			t[k] = mergePatch(t[k], v)
		}
	}
	return t
}

// modify is Update_Event_Subscription by PATCH: PATCH .../{subscriberId}/
// subscriptions/{subscriptionId} with an EventSubscriptionPatch in
// application/merge-patch+json (TS 29.222 cl. 5.4.2.5 and 8.3.2.3.3.3). The
// patch goes on the representation, only with the attributes of
// EventSubscriptionPatch, and the result is checked as in a PUT.
func (a *eventsAPI) modify(c *gin.Context) {
	sub, ok := a.subscriber(c)
	if !ok {
		return
	}
	ctx := a.s.Context()
	id := c.Param("subscriptionId")
	current, ok := ctx.Subscription(sub.Kind, sub.Id, id)
	if !ok {
		subscriptionNotFound(c)
		return
	}
	body, ok := readBody(c, "application/merge-patch+json")
	if !ok {
		return
	}
	var patch map[string]any
	if err := json.Unmarshal(body, &patch); err != nil || patch == nil {
		util.WriteProblem(c, util.Problem(http.StatusBadRequest, util.CauseInvalidMsgFormat,
			"the body is not a JSON object"))
		return
	}
	only := map[string]any{}
	for _, k := range patchable {
		if v, present := patch[k]; present {
			only[k] = v
		}
	}
	var target any
	b, _ := json.Marshal(current)
	_ = json.Unmarshal(b, &target)
	merged, err := json.Marshal(mergePatch(target, only))
	if err != nil {
		util.WriteProblem(c, util.Problem(http.StatusInternalServerError, util.CauseSystemFailure, ""))
		return
	}
	var req models.CapifEventSubscription
	if err = json.Unmarshal(merged, &req); err != nil {
		util.WriteProblem(c, util.Problem(http.StatusBadRequest, util.CauseInvalidMsgFormat, jsonErrorDetail(err)))
		return
	}
	a.replace(c, sub, id, req, current.SupportedFeatures)
}

// delete is Unsubscribe_Event: DELETE .../{subscriberId}/subscriptions/
// {subscriptionId} (TS 29.222 cl. 5.4.2.3 and 8.3.2.3.3.1).
func (a *eventsAPI) delete(c *gin.Context) {
	sub, ok := a.subscriber(c)
	if !ok {
		return
	}
	if !a.s.Context().DeleteSubscription(sub.Kind, sub.Id, c.Param("subscriptionId")) {
		subscriptionNotFound(c)
		return
	}
	c.Status(http.StatusNoContent)
}
