package context

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/logger"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

// SubscriberKind is the interface of an event subscriber, which tells what its
// {subscriberId} is and how the CCF verifies it (TS 29.222 cl. 5.4.2.2.2
// step 1).
type SubscriberKind int

const (
	// SubscriberInvoker is an API invoker, on CAPIF-1e: its API invoker ID.
	SubscriberInvoker SubscriberKind = iota + 1
	// SubscriberAef is an API exposing function, on CAPIF-3: its aefId.
	SubscriberAef
	// SubscriberApiManagement is an API management function, on CAPIF-5: its
	// identifier in the configuration (TS 23.222 cl. 6.3.6).
	SubscriberApiManagement
)

// Subscriber is the verified identity of an event subscriber.
type Subscriber struct {
	Kind SubscriberKind
	Id   string
	// Provider is the API provider domain of an AEF or of an API management
	// function.
	Provider factory.Provider
	// Apis are the API names of the invoker profile of an API invoker.
	Apis []string
}

// EnhancedEventReport is the SupportedFeatures of Enhanced_event_report,
// feature 3 of CAPIF_Events_API (TS 29.222 table 8.3.6-1; TS 29.571
// table 5.2.2-1): the only feature of the API that the CCF supports.
const EnhancedEventReport = "4"

// eventClass groups the events by the identifiers of their eventDetail and of
// their filters (TS 29.222 cl. 5.4.2.2.2).
type eventClass int

const (
	invokerEvents      eventClass = iota + 1 // apiInvokerIds
	availabilityEvents                       // apiIds
	invocationEvents                         // invocationLogs; filters apiInvokerIds, aefIds and apiIds
)

// detected are the events the CCF detects.
var detected = map[models.CapifEvent]eventClass{
	models.CapifEvent_API_INVOKER_ONBOARDED:             invokerEvents,
	models.CapifEvent_API_INVOKER_OFFBOARDED:            invokerEvents,
	models.CapifEvent_API_INVOKER_AUTHORIZATION_REVOKED: invokerEvents,
	models.CapifEvent_SERVICE_API_AVAILABLE:             availabilityEvents,
	models.CapifEvent_SERVICE_API_UNAVAILABLE:           availabilityEvents,
	models.CapifEvent_SERVICE_API_INVOCATION_SUCCESS:    invocationEvents,
	models.CapifEvent_SERVICE_API_INVOCATION_FAILURE:    invocationEvents,
}

// Detected tells whether the CCF detects the event.
func Detected(e models.CapifEvent) bool {
	return detected[e] != 0
}

// MaySubscribe tells whether a subscriber of the kind may subscribe to an
// event the CCF detects: an API invoker only to the availability of the
// service APIs of its profile.
func MaySubscribe(kind SubscriberKind, e models.CapifEvent) bool {
	class := detected[e]
	if kind == SubscriberInvoker {
		return class == availabilityEvents
	}
	return class != 0
}

// FilterNotFor returns an attribute of the filter that does not apply to the
// event, "" when there is none (TS 29.222 cl. 5.4.2.2.2): apiInvokerIds for
// the events of the API invokers, apiIds for the availability of the service
// APIs, and the three for the invocations.
func FilterNotFor(e models.CapifEvent, f models.CapifEventFilter) string {
	switch detected[e] {
	case invokerEvents:
		if f.ApiIds != nil {
			return "apiIds"
		}
		if f.AefIds != nil {
			return "aefIds"
		}
	case availabilityEvents:
		if f.ApiInvokerIds != nil {
			return "apiInvokerIds"
		}
		if f.AefIds != nil {
			return "aefIds"
		}
	}
	return ""
}

// repPeriodUnit is the unit of repPeriod, a DurationSec (TS 29.571); the
// tests shorten it.
var repPeriodUnit = time.Second

// subscription is an "Individual CAPIF Events Subscription" resource
// (TS 29.222 cl. 8.3.2.3).
type subscription struct {
	id  string
	sub Subscriber
	// rep is the representation, as checked: without the attributes of the
	// features not negotiated.
	rep models.CapifEventSubscription
	// reports counts the notifications toward maxReportNbr.
	reports int
	// pending holds, with PERIODIC, the occurrences of the period by event.
	pending map[models.CapifEvent]*models.CapifEventDetail
	stop    chan struct{} // ends the PERIODIC reports
	monitor *time.Timer   // ends the subscription at monDur
	queue   *queue
}

func (s *subscription) enhanced() bool {
	return s.rep.SupportedFeatures == EnhancedEventReport
}

// passes tells whether the items of an occurrence pass one of the filters of
// the event (TS 29.222 table 8.3.4.2.2-1: a filter by event, at its index):
// each list present has to hold the item. Without the feature or the
// filters, everything passes.
func (s *subscription) passes(e models.CapifEvent, invokerId, aefId, apiId string) bool {
	if !s.enhanced() || len(s.rep.EventFilters) == 0 {
		return true
	}
	for i, ev := range s.rep.Events {
		if ev != e || i >= len(s.rep.EventFilters) {
			continue
		}
		f := s.rep.EventFilters[i]
		if (f.ApiInvokerIds == nil || slices.Contains(f.ApiInvokerIds, invokerId)) &&
			(f.AefIds == nil || slices.Contains(f.AefIds, aefId)) &&
			(f.ApiIds == nil || slices.Contains(f.ApiIds, apiId)) {
			return true
		}
	}
	return false
}

// seesApi tells whether the subscriber sees a service API: an AEF, those it
// exposes; an API management function, those its provider published; an
// API invoker, those of its profile.
func (sub *Subscriber) seesApi(api PublishedAPI) bool {
	switch sub.Kind {
	case SubscriberAef:
		for _, p := range api.Description.AefProfiles {
			if p.AefId == sub.Id {
				return true
			}
		}
	case SubscriberApiManagement:
		return api.ApfId == sub.Provider.ApfId
	case SubscriberInvoker:
		return slices.Contains(sub.Apis, api.Description.ApiName)
	}
	return false
}

// hasAef tells whether aefId is the subscriber or an AEF of its provider.
func (sub *Subscriber) hasAef(aefId string) bool {
	switch sub.Kind {
	case SubscriberAef:
		return aefId == sub.Id
	case SubscriberApiManagement:
		return slices.Contains(sub.Provider.AefIds, aefId)
	}
	return false
}

// seesInvoker tells whether the subscriber of s sees an API invoker in an
// event: when onboarded, the API invokers with one of its service APIs in
// the profile; when offboarded, those with a security context for one of its
// AEFs; when revoked, those revoked at one of its AEFs.
func (c *CCFContext) seesInvoker(s *subscription, e models.CapifEvent, inv *Invoker, apis []PublishedAPI) bool {
	switch e {
	case models.CapifEvent_API_INVOKER_ONBOARDED:
		profile, _ := c.cfg.Profile(inv.Profile)
		for _, api := range apis {
			if slices.Contains(profile.Apis, api.Description.ApiName) && s.sub.seesApi(api) {
				return true
			}
		}
	case models.CapifEvent_API_INVOKER_OFFBOARDED:
		if inv.Security != nil {
			for _, aef := range inv.Security.Aefs {
				if s.sub.hasAef(aef) {
					return true
				}
			}
		}
	case models.CapifEvent_API_INVOKER_AUTHORIZATION_REVOKED:
		for _, r := range inv.Revoked {
			if s.sub.hasAef(r.AefId) {
				return true
			}
		}
	}
	return false
}

// published returns the published service APIs, ordered by API identifier.
func (c *CCFContext) published() []PublishedAPI {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]PublishedAPI, 0, len(c.apis))
	for _, api := range c.apis {
		out = append(out, *api)
	}
	slices.SortFunc(out, func(a, b PublishedAPI) int {
		return strings.Compare(a.Description.ApiId, b.Description.ApiId)
	})
	return out
}

// onboarded returns the onboarded API invokers, ordered by API invoker ID.
func (c *CCFContext) onboarded() []Invoker {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Invoker, 0, len(c.invokers))
	for _, inv := range c.invokers {
		out = append(out, copyInvoker(inv))
	}
	slices.SortFunc(out, func(a, b Invoker) int {
		return strings.Compare(a.Id, b.Id)
	})
	return out
}

func cloneSubscription(rep models.CapifEventSubscription) models.CapifEventSubscription {
	rep.Events = slices.Clone(rep.Events)
	if rep.EventFilters != nil {
		filters := make([]models.CapifEventFilter, len(rep.EventFilters))
		for i, f := range rep.EventFilters {
			filters[i] = models.CapifEventFilter{
				ApiIds:        slices.Clone(f.ApiIds),
				ApiInvokerIds: slices.Clone(f.ApiInvokerIds),
				AefIds:        slices.Clone(f.AefIds),
			}
		}
		rep.EventFilters = filters
	}
	if rep.EventReq != nil {
		r := *rep.EventReq
		if r.MonDur != nil {
			t := *r.MonDur
			r.MonDur = &t
		}
		rep.EventReq = &r
	}
	return rep
}

// eventList is the list of events for the log.
func eventList(events []models.CapifEvent) string {
	names := make([]string, len(events))
	for i, e := range events {
		names[i] = string(e)
	}
	return strings.Join(names, ", ")
}

// distinct returns the events without repetitions, in their order.
func distinct(events []models.CapifEvent) []models.CapifEvent {
	var out []models.CapifEvent
	for _, e := range events {
		if !slices.Contains(out, e) {
			out = append(out, e)
		}
	}
	return out
}

// CreateSubscription stores a checked event subscription of sub, with the
// negotiated features, and returns its identifier, a UUID v4.
func (c *CCFContext) CreateSubscription(sub Subscriber, rep models.CapifEventSubscription) string {
	s := &subscription{id: uuid.New().String(), sub: sub, rep: cloneSubscription(rep), queue: newQueue()}
	s.sub.Apis = slices.Clone(sub.Apis)
	c.evMu.Lock()
	defer c.evMu.Unlock()
	c.subs[s.id] = s
	c.arm(s)
	logger.CapifLog.Infof("Event subscription %s of %s created: %s, features %s", s.id, sub.Id,
		eventList(rep.Events), rep.SupportedFeatures)
	return s.id
}

// lookup returns a subscription of the subscriber; c.evMu is held.
func (c *CCFContext) lookup(kind SubscriberKind, subscriberId, id string) *subscription {
	s := c.subs[id]
	if s == nil || s.sub.Kind != kind || s.sub.Id != subscriberId {
		return nil
	}
	return s
}

// Subscription returns the representation of a subscription of the
// subscriber.
func (c *CCFContext) Subscription(kind SubscriberKind, subscriberId, id string) (models.CapifEventSubscription, bool) {
	c.evMu.Lock()
	defer c.evMu.Unlock()
	s := c.lookup(kind, subscriberId, id)
	if s == nil {
		return models.CapifEventSubscription{}, false
	}
	return cloneSubscription(s.rep), true
}

// UpdateSubscription replaces a subscription of the subscriber, by PUT or
// PATCH (TS 29.222 cl. 5.4.2.5). The count of the reports and the period
// start again, without an immediate report; the notifications already queued
// keep their destination.
func (c *CCFContext) UpdateSubscription(kind SubscriberKind, subscriberId, id string,
	rep models.CapifEventSubscription,
) bool {
	c.evMu.Lock()
	defer c.evMu.Unlock()
	s := c.lookup(kind, subscriberId, id)
	if s == nil {
		return false
	}
	s.disarm()
	s.rep = cloneSubscription(rep)
	s.reports = 0
	c.arm(s)
	logger.CapifLog.Infof("Event subscription %s of %s updated: %s, features %s", id, subscriberId,
		eventList(rep.Events), rep.SupportedFeatures)
	return true
}

// DeleteSubscription deletes a subscription of the subscriber
// (TS 29.222 cl. 5.4.2.3); its queued notifications are dropped.
func (c *CCFContext) DeleteSubscription(kind SubscriberKind, subscriberId, id string) bool {
	c.evMu.Lock()
	defer c.evMu.Unlock()
	s := c.lookup(kind, subscriberId, id)
	if s == nil {
		return false
	}
	delete(c.subs, id)
	s.disarm()
	c.notifier.cancel(s.queue)
	logger.CapifLog.Infof("Event subscription %s of %s deleted", id, subscriberId)
	return true
}

// EndSubscriptionsOf ends the subscriptions of a subscriber that is gone,
// such as an API invoker offboarded; their queued notifications are dropped.
func (c *CCFContext) EndSubscriptionsOf(kind SubscriberKind, subscriberId, reason string) {
	c.evMu.Lock()
	defer c.evMu.Unlock()
	var ended []*subscription
	for _, s := range c.subs {
		if s.sub.Kind == kind && s.sub.Id == subscriberId {
			ended = append(ended, s)
		}
	}
	slices.SortFunc(ended, func(a, b *subscription) int { return strings.Compare(a.id, b.id) })
	for _, s := range ended {
		c.end(s, reason, true)
	}
}

// arm starts the PERIODIC reports and the end at monDur; c.evMu is held.
func (c *CCFContext) arm(s *subscription) {
	r := s.rep.EventReq
	if r == nil {
		return
	}
	if r.NotifMethod == models.SmfEventExposureNotificationMethod_PERIODIC && r.RepPeriod > 0 {
		s.pending = map[models.CapifEvent]*models.CapifEventDetail{}
		s.stop = make(chan struct{})
		go c.periodic(s, time.Duration(r.RepPeriod)*repPeriodUnit, s.stop)
	}
	if r.MonDur != nil {
		var t *time.Timer
		t = time.AfterFunc(r.MonDur.Sub(c.Now()), func() {
			c.evMu.Lock()
			defer c.evMu.Unlock()
			if c.subs[s.id] == s && s.monitor == t {
				c.end(s, "monitoring duration reached", false)
			}
		})
		s.monitor = t
	}
}

// disarm stops the PERIODIC reports and the end at monDur, and drops the
// occurrences of the period; c.evMu is held.
func (s *subscription) disarm() {
	if s.stop != nil {
		close(s.stop)
		s.stop = nil
	}
	if s.monitor != nil {
		s.monitor.Stop()
		s.monitor = nil
	}
	s.pending = nil
}

// end deletes a subscription that ended, without a notification (TS 23.222
// cl. 8.9 NOTE). The notifications already queued still go, unless cancel;
// c.evMu is held.
func (c *CCFContext) end(s *subscription, reason string, cancel bool) {
	delete(c.subs, s.id)
	s.disarm()
	if cancel {
		c.notifier.cancel(s.queue)
	}
	logger.CapifLog.Infof("Event subscription %s of %s ended: %s", s.id, s.sub.Id, reason)
}

// periodic sends the PERIODIC reports of s until stop.
func (c *CCFContext) periodic(s *subscription, period time.Duration, stop chan struct{}) {
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		c.evMu.Lock()
		select {
		case <-stop:
			c.evMu.Unlock()
			return
		default:
		}
		pending := s.pending
		s.pending = map[models.CapifEvent]*models.CapifEventDetail{}
		for _, e := range distinct(s.rep.Events) {
			if d := pending[e]; d != nil && !c.notify(s, e, *d) {
				break
			}
		}
		c.evMu.Unlock()
	}
}

// occur takes an occurrence of e for s, with the items that s sees and that
// pass its filters: a notification, or, with PERIODIC, the occurrences of
// the period; c.evMu is held.
func (c *CCFContext) occur(s *subscription, e models.CapifEvent, detail models.CapifEventDetail) {
	if s.pending == nil {
		c.notify(s, e, detail)
		return
	}
	p := s.pending[e]
	if p == nil {
		p = &models.CapifEventDetail{}
		s.pending[e] = p
	}
	for _, id := range detail.ApiIds {
		if !slices.Contains(p.ApiIds, id) {
			p.ApiIds = append(p.ApiIds, id)
		}
	}
	for _, id := range detail.ApiInvokerIds {
		if !slices.Contains(p.ApiInvokerIds, id) {
			p.ApiInvokerIds = append(p.ApiInvokerIds, id)
		}
	}
	p.InvocationLogs = append(p.InvocationLogs, detail.InvocationLogs...)
}

// notify queues a notification of e and counts it (TS 29.222 cl. 5.4.2.4):
// with the feature, the eventDetail. At the last report of the subscription
// (ONE_TIME or maxReportNbr), it ends the subscription and returns false;
// c.evMu is held.
func (c *CCFContext) notify(s *subscription, e models.CapifEvent, detail models.CapifEventDetail) bool {
	n := models.CapifEventNotification{SubscriptionId: s.id, Events: e}
	if s.enhanced() {
		n.EventDetail = &detail
	}
	body, err := json.Marshal(n)
	if err != nil {
		logger.CapifLog.Errorf("Notification of %s (subscription %s) not built: %v", e, s.id, err)
		return true
	}
	c.notifier.enqueue(s.queue, notice{
		kind: s.sub.Kind, subscriberId: s.sub.Id, subscription: s.id, event: e,
		destination: s.rep.NotificationDestination, body: body,
	})
	s.reports++
	r := s.rep.EventReq
	switch {
	case r == nil:
	case r.NotifMethod == models.SmfEventExposureNotificationMethod_ONE_TIME:
		c.end(s, "one-time report", false)
		return false
	case r.MaxReportNbr > 0 && s.reports >= int(r.MaxReportNbr):
		c.end(s, "maximum number of reports reached", false)
		return false
	}
	return true
}

// subscriptionsTo returns the subscriptions to the event, ordered by
// identifier; c.evMu is held.
func (c *CCFContext) subscriptionsTo(e models.CapifEvent) []*subscription {
	var out []*subscription
	for _, s := range c.subs {
		if slices.Contains(s.rep.Events, e) {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b *subscription) int { return strings.Compare(a.id, b.id) })
	return out
}

// InvokerEvent reports an event of an API invoker (TS 29.222 cl. 5.4.2.2.2):
// API_INVOKER_ONBOARDED after its onboarding, API_INVOKER_OFFBOARDED after
// its offboarding, with the profile the CCF deleted.
func (c *CCFContext) InvokerEvent(e models.CapifEvent, inv Invoker) {
	apis := c.published()
	c.evMu.Lock()
	defer c.evMu.Unlock()
	for _, s := range c.subscriptionsTo(e) {
		if c.seesInvoker(s, e, &inv, apis) && s.passes(e, inv.Id, "", "") {
			c.occur(s, e, models.CapifEventDetail{ApiInvokerIds: []string{inv.Id}})
		}
	}
}

// ApiEvent reports the availability of a service API (TS 29.222
// cl. 5.4.2.2.2): SERVICE_API_AVAILABLE after its publication,
// SERVICE_API_UNAVAILABLE after it is unpublished or replaced.
func (c *CCFContext) ApiEvent(e models.CapifEvent, api PublishedAPI) {
	c.evMu.Lock()
	defer c.evMu.Unlock()
	for _, s := range c.subscriptionsTo(e) {
		if s.sub.seesApi(api) && s.passes(e, "", "", api.Description.ApiId) {
			c.occur(s, e, models.CapifEventDetail{ApiIds: []string{api.Description.ApiId}})
		}
	}
}

// ImmediateReport sends, after the creation of a subscription with immRep, a
// notification for each subscribed event with a state at that moment: the
// published service APIs, the onboarded API invokers and the revoked ones that
// the subscriber sees and that pass its filters. The other events have no
// state.
func (c *CCFContext) ImmediateReport(id string) {
	apis, invokers := c.published(), c.onboarded()
	c.evMu.Lock()
	defer c.evMu.Unlock()
	s := c.subs[id]
	if s == nil || s.rep.EventReq == nil || !s.rep.EventReq.ImmRep {
		return
	}
	for _, e := range distinct(s.rep.Events) {
		var d models.CapifEventDetail
		switch e {
		case models.CapifEvent_SERVICE_API_AVAILABLE:
			for _, api := range apis {
				if s.sub.seesApi(api) && s.passes(e, "", "", api.Description.ApiId) {
					d.ApiIds = append(d.ApiIds, api.Description.ApiId)
				}
			}
		case models.CapifEvent_API_INVOKER_ONBOARDED, models.CapifEvent_API_INVOKER_AUTHORIZATION_REVOKED:
			for i := range invokers {
				if c.seesInvoker(s, e, &invokers[i], apis) && s.passes(e, invokers[i].Id, "", "") {
					d.ApiInvokerIds = append(d.ApiInvokerIds, invokers[i].Id)
				}
			}
		}
		if len(d.ApiIds) == 0 && len(d.ApiInvokerIds) == 0 {
			continue
		}
		if !c.notify(s, e, d) {
			return
		}
	}
}
