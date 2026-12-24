package context

import (
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/free5gc/openapi/models"
)

// logEntry is an entry of an API invocation log stored at the CCF
// (TS 23.222 cl. 8.19.3 step 2): a Log of an InvocationLog, with the AEF and
// the API invoker of the InvocationLog, the identifier of its resource and
// when it came.
type logEntry struct {
	logId     string
	aefId     string
	invokerId string
	arrival   time.Time
	log       models.CapifLog
}

// at is the time of an entry: its invocationTime or, without it, its
// arrival.
func (e *logEntry) at() time.Time {
	if e.log.InvocationTime != nil {
		return *e.log.InvocationTime
	}
	return e.arrival
}

// invocationLogs holds the entries in the order of their arrival: each one for
// retention, and at most maxEntries, the oldest leaving first (TS 23.222
// cl. 8.19.3 NOTE 2).
type invocationLogs struct {
	mu         sync.Mutex
	entries    []logEntry
	retention  time.Duration
	maxEntries int
}

// prune drops the entries older than the retention; l.mu is held.
func (l *invocationLogs) prune(now time.Time) {
	i := 0
	for i < len(l.entries) && now.Sub(l.entries[i].arrival) > l.retention {
		i++
	}
	if i > 0 {
		l.entries = slices.Delete(l.entries, 0, i)
	}
}

// StoreInvocationLog stores the entries of an InvocationLog that the caller
// checked, as the resource logId, a UUID v4, and returns logId (TS 29.222
// cl. 5.8.2.2.2).
func (c *CCFContext) StoreInvocationLog(l models.CapifInvocationLog) string {
	id := uuid.New().String()
	now := c.Now()
	c.logs.mu.Lock()
	defer c.logs.mu.Unlock()
	c.logs.prune(now)
	for _, e := range l.Logs {
		c.logs.entries = append(c.logs.entries, logEntry{
			logId: id, aefId: l.AefId, invokerId: l.ApiInvokerId, arrival: now, log: e,
		})
	}
	if over := len(c.logs.entries) - c.logs.maxEntries; over > 0 {
		c.logs.entries = slices.Delete(c.logs.entries, 0, over)
	}
	return id
}

// LogFilter selects the entries of API invocation logs by the query
// parameters of Query_API_Invocation_Log (TS 29.222 table 8.8.2.2.3.1-1); at
// is the time of the entry.
type LogFilter func(aefId, invokerId string, at time.Time, l *models.CapifLog) bool

// InvocationLogs returns the entries of the AEFs aefIds that pass, in one
// InvocationLog by AEF and API invoker (TS 29.222 cl. 5.9.2.2.2): the entries
// in the order of their time, and the InvocationLogs in the order of their
// first entry.
func (c *CCFContext) InvocationLogs(aefIds []string, pass LogFilter) []models.CapifInvocationLog {
	var found []logEntry
	c.logs.mu.Lock()
	c.logs.prune(c.Now())
	for i := range c.logs.entries {
		e := &c.logs.entries[i]
		if slices.Contains(aefIds, e.aefId) && pass(e.aefId, e.invokerId, e.at(), &e.log) {
			found = append(found, *e)
		}
	}
	c.logs.mu.Unlock()
	slices.SortStableFunc(found, func(a, b logEntry) int { return a.at().Compare(b.at()) })
	type pair struct{ aefId, invokerId string }
	index := map[pair]int{}
	var out []models.CapifInvocationLog
	for _, e := range found {
		k := pair{e.aefId, e.invokerId}
		i, ok := index[k]
		if !ok {
			i = len(out)
			index[k] = i
			out = append(out, models.CapifInvocationLog{AefId: e.aefId, ApiInvokerId: e.invokerId})
		}
		out[i].Logs = append(out[i].Logs, e.log)
	}
	return out
}

// InvocationEvent reports an entry of an API invocation log (TS 29.222
// cl. 5.4.2.2.2): SERVICE_API_INVOCATION_SUCCESS for a result 2xx,
// SERVICE_API_INVOCATION_FAILURE for any other, with an InvocationLog of that
// entry alone in eventDetail. An AEF sees the entries of its own logs, an API
// management function those of the AEFs of its provider.
func (c *CCFContext) InvocationEvent(aefId, invokerId string, l models.CapifLog) {
	e := models.CapifEvent_SERVICE_API_INVOCATION_FAILURE
	if code, err := strconv.Atoi(l.Result); err == nil && code >= 200 && code < 300 {
		e = models.CapifEvent_SERVICE_API_INVOCATION_SUCCESS
	}
	c.evMu.Lock()
	defer c.evMu.Unlock()
	for _, s := range c.subscriptionsTo(e) {
		if s.sub.hasAef(aefId) && s.passes(e, invokerId, aefId, l.ApiId) {
			c.occur(s, e, models.CapifEventDetail{InvocationLogs: []models.CapifInvocationLog{
				{AefId: aefId, ApiInvokerId: invokerId, Logs: []models.CapifLog{l}},
			}})
		}
	}
}
