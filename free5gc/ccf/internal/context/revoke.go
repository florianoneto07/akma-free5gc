package context

import (
	"encoding/json"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/logger"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

// RevokedApi is a service API whose authorization the CCF revoked for an API
// invoker at an API exposing function: "it may update the list of
// unauthorized APIs locally" (TS 29.222 cl. 5.6.2.5.2). The API name keeps
// the revocation when the API is published again with another API identifier.
// The list stays in the profile until the API invoker offboards: the norm does
// not say how long a revocation lasts.
type RevokedApi struct {
	AefId   string
	ApiName string
	ApiId   string
}

// ApiRef names a published service API.
type ApiRef struct {
	ApiId   string
	ApiName string
}

// Target holds the service APIs that a revocation names, by API exposing
// function.
type Target map[string][]ApiRef

func (t Target) add(aefId string, api ApiRef) {
	for _, a := range t[aefId] {
		if a.ApiId == api.ApiId {
			return
		}
	}
	t[aefId] = append(t[aefId], api)
}

// Aefs returns the API exposing functions of the target, in order.
func (t Target) Aefs() []string {
	out := make([]string, 0, len(t))
	for aef := range t {
		out = append(out, aef)
	}
	slices.Sort(out)
	return out
}

// ApiIds returns the identifiers of the service APIs at aefId, in order.
func (t Target) ApiIds(aefId string) []string {
	out := make([]string, 0, len(t[aefId]))
	for _, a := range t[aefId] {
		out = append(out, a.ApiId)
	}
	slices.Sort(out)
	return out
}

// Revocation is a revocation done: the profile of the API invoker after it,
// the service APIs revoked and the notification destination of the security
// method, "" without one.
type Revocation struct {
	Invoker     Invoker
	Target      Target
	Destination string
}

// TargetOfApiIds returns the service APIs apiIds at the API exposing
// functions aefIds. It returns the first API identifier that is not published
// with an AEF profile of one of them, with a nil target.
func (c *CCFContext) TargetOfApiIds(aefIds, apiIds []string) (Target, string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	t := Target{}
	for _, id := range apiIds {
		api, ok := c.apis[id]
		found := false
		if ok {
			for _, p := range api.Description.AefProfiles {
				if slices.Contains(aefIds, p.AefId) {
					t.add(p.AefId, ApiRef{ApiId: id, ApiName: api.Description.ApiName})
					found = true
				}
			}
		}
		if !found {
			return nil, id
		}
	}
	return t, ""
}

// TargetOfAefs returns every service API published with an AEF profile of
// one of aefIds.
func (c *CCFContext) TargetOfAefs(aefIds []string) Target {
	c.mu.RLock()
	defer c.mu.RUnlock()
	t := Target{}
	for id, api := range c.apis {
		for _, p := range api.Description.AefProfiles {
			if slices.Contains(aefIds, p.AefId) {
				t.add(p.AefId, ApiRef{ApiId: id, ApiName: api.Description.ApiName})
			}
		}
	}
	return t
}

// TargetOfApiNames returns the service APIs named names that apfId
// published, at each of their API exposing functions. It returns the first
// name that apfId did not publish, with a nil target.
func (c *CCFContext) TargetOfApiNames(apfId string, names []string) (Target, string) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	t := Target{}
	for _, name := range names {
		found := false
		for id, api := range c.apis {
			if api.ApfId != apfId || api.Description.ApiName != name {
				continue
			}
			for _, p := range api.Description.AefProfiles {
				t.add(p.AefId, ApiRef{ApiId: id, ApiName: name})
				found = true
			}
		}
		if !found {
			return nil, name
		}
	}
	return t, ""
}

// PublishedApiNames returns the names of the service APIs that apfId
// published, in order.
func (c *CCFContext) PublishedApiNames(apfId string) []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out []string
	for _, api := range c.apis {
		if api.ApfId == apfId && !slices.Contains(out, api.Description.ApiName) {
			out = append(out, api.Description.ApiName)
		}
	}
	slices.Sort(out)
	return out
}

// AefApiRoot returns the apiRoot of an API exposing function, from the first
// interface it published with a host and a port, ordered by API identifier:
// its FQDN or its IPv4 address, with https.
func (c *CCFContext) AefApiRoot(aefId string) (string, bool) {
	for _, api := range c.published() {
		for _, p := range api.Description.AefProfiles {
			if p.AefId != aefId {
				continue
			}
			for _, i := range p.InterfaceDescriptions {
				host := i.Fqdn
				if host == "" {
					host = i.Ipv4Addr
				}
				if host != "" && i.Port > 0 {
					return "https://" + net.JoinHostPort(host, strconv.Itoa(int(i.Port))), true
				}
			}
		}
	}
	return "", false
}

// revokedAt tells whether the API apiName is revoked at aefId.
func (inv *Invoker) revokedAt(aefId, apiName string) bool {
	return slices.ContainsFunc(inv.Revoked, func(r RevokedApi) bool {
		return r.AefId == aefId && r.ApiName == apiName
	})
}

// allRevokedLocked tells whether the API invoker has an API revoked at aefId
// and every API of its profile published at aefId revoked; c.mu is held.
func (c *CCFContext) allRevokedLocked(inv *Invoker, profile factory.InvokerProfile, aefId string) bool {
	if !slices.ContainsFunc(inv.Revoked, func(r RevokedApi) bool { return r.AefId == aefId }) {
		return false
	}
	for _, api := range c.apis {
		if !slices.Contains(profile.Apis, api.Description.ApiName) {
			continue
		}
		for _, p := range api.Description.AefProfiles {
			if p.AefId == aefId && !inv.revokedAt(aefId, api.Description.ApiName) {
				return false
			}
		}
	}
	return true
}

// AllRevokedAt tells whether the authorization of the API invoker id is
// revoked for every API of its profile at aefId: then its security method
// there is "not allowed by the local policy" (TS 29.222 table 8.5.4.2.3-1).
func (c *CCFContext) AllRevokedAt(id, aefId string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	inv, ok := c.invokers[id]
	if !ok {
		return false
	}
	profile, _ := c.cfg.Profile(inv.Profile)
	return c.allRevokedLocked(inv, profile, aefId)
}

// RevokedAt tells whether the authorization of the API invoker id is revoked
// for the API apiName at aefId.
func (c *CCFContext) RevokedAt(id, aefId, apiName string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	inv, ok := c.invokers[id]
	return ok && inv.revokedAt(aefId, apiName)
}

// Revoke revokes the authorization of the API invoker id for the service APIs
// of t (TS 29.222 cl. 5.6.2.5.2; TS 23.222 cl. 8.23.3 step 3 and cl. 8.23.4
// step 5): it keeps them in the profile, and removes from the security
// context the items of the API exposing functions with every API of the
// profile revoked, and the security context left without items. With
// deleteContext, the security context goes, as the resource of the DELETE.
func (c *CCFContext) Revoke(id string, t Target, deleteContext bool) (Revocation, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	inv, ok := c.invokers[id]
	if !ok {
		return Revocation{}, false
	}
	rev := Revocation{Target: t}
	if inv.Security != nil {
		rev.Destination = inv.Security.NotificationDestination
	}
	for _, aef := range t.Aefs() {
		for _, api := range t[aef] {
			if !inv.revokedAt(aef, api.ApiName) {
				inv.Revoked = append(inv.Revoked, RevokedApi{AefId: aef, ApiName: api.ApiName, ApiId: api.ApiId})
			}
		}
	}
	switch {
	case deleteContext:
		inv.Security = nil
	case inv.Security != nil:
		profile, _ := c.cfg.Profile(inv.Profile)
		sc := inv.Security
		var items []models.CapifSecurityInformation
		var aefs []string
		for i, item := range sc.Items {
			if aef := sc.Aefs[i]; aef != "" && t[aef] != nil && c.allRevokedLocked(inv, profile, aef) {
				continue
			}
			items = append(items, item)
			aefs = append(aefs, sc.Aefs[i])
		}
		if len(items) == 0 {
			inv.Security = nil
		} else {
			sc.Items, sc.Aefs = items, aefs
		}
	}
	rev.Invoker = copyInvoker(inv)
	return rev, true
}

// NotifyRevocation notifies the API invoker of a revocation (TS 29.222
// cl. 5.6.2.5.2 and 8.5.3.2; TS 23.222 cl. 8.23.3 step 6): a
// SecurityNotification by API exposing function, at the notification
// destination of Obtain_Security_Method, in the background, with the
// attempts of the other notifications. Without a security method, there is no
// destination and no notification.
func (c *CCFContext) NotifyRevocation(rev Revocation, cause models.CapifCause) {
	id := rev.Invoker.Id
	if rev.Destination == "" {
		logger.CapifLog.Warnf("Revocation not notified to API invoker %s: no security method", id)
		return
	}
	c.evMu.Lock()
	defer c.evMu.Unlock()
	q := c.notices[id]
	if q == nil {
		q = newQueue()
		c.notices[id] = q
	}
	for _, aef := range rev.Target.Aefs() {
		body, err := json.Marshal(models.CapifSecurityNotification{
			ApiInvokerId: id,
			AefId:        aef,
			ApiIds:       rev.Target.ApiIds(aef),
			Cause:        cause,
		})
		if err != nil {
			logger.CapifLog.Errorf("Revocation notification of API invoker %s not built: %v", id, err)
			continue
		}
		c.notifier.enqueue(q, notice{
			kind: SubscriberInvoker, subscriberId: id, revocation: true,
			destination: rev.Destination, body: body,
		})
	}
}

// EndNotices drops the revocation notifications still queued for an API
// invoker that offboarded.
func (c *CCFContext) EndNotices(id string) {
	c.evMu.Lock()
	defer c.evMu.Unlock()
	if q := c.notices[id]; q != nil {
		c.notifier.cancel(q)
		delete(c.notices, id)
	}
}

// RevocationEvent reports API_INVOKER_AUTHORIZATION_REVOKED (TS 29.222
// cl. 5.4.2.2.2) to the subscribers that see one of the API exposing
// functions of the revocation.
func (c *CCFContext) RevocationEvent(rev Revocation) {
	e := models.CapifEvent_API_INVOKER_AUTHORIZATION_REVOKED
	aefs := rev.Target.Aefs()
	c.evMu.Lock()
	defer c.evMu.Unlock()
	for _, s := range c.subscriptionsTo(e) {
		if slices.ContainsFunc(aefs, s.sub.hasAef) && s.passes(e, rev.Invoker.Id, "", "") {
			c.occur(s, e, models.CapifEventDetail{ApiInvokerIds: []string{rev.Invoker.Id}})
		}
	}
}

// AefClient returns the HTTP client of the requests of the CCF to the API
// exposing functions: the TLS of the internal interface, HTTP/1.1 (TS 29.222
// cl. 7.2) and the time of the notifications for the answer.
func (c *CCFContext) AefClient() *http.Client {
	n := c.notifier
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.clients[SubscriberAef]
}

// ApiIdList returns the API identifiers of the revocation at aefId, for the
// log.
func (rev Revocation) ApiIdList(aefId string) string {
	return strings.Join(rev.Target.ApiIds(aefId), ", ")
}
