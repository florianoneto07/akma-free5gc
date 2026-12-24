package context

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/internal/logger"
	"github.com/florianoneto07/akma-free5gc/free5gc/ccf/pkg/factory"
	"github.com/free5gc/openapi/models"
)

// notifyRetryBase is the wait before the second attempt of a notification;
// each next wait is three times the previous one. The tests shorten it.
var notifyRetryBase = time.Second

// Notifier delivers the notifications of the CCF (TS 29.222 cl. 7.6). In the
// notifications, the CCF is the HTTP client, as the SCEF in TS 29.122: HTTP/1.1
// over TLS, with the connection kept by destination (TS 29.122 cl. 5.2.2.1 and
// 5.2.5.2), and one redirection followed (cl. 5.2.10). Each subscription has a
// queue, delivered in order in the background.
type Notifier struct {
	timeout time.Duration
	retries int

	mu      sync.Mutex
	clients map[SubscriberKind]*http.Client
	active  int // queues being delivered
	idle    *sync.Cond
}

// notice is one notification to deliver: of an event, or, with revocation,
// the revocation of the authorization of an API invoker (TS 29.222
// cl. 8.5.3.2).
type notice struct {
	kind         SubscriberKind
	subscriberId string
	subscription string
	event        models.CapifEvent
	revocation   bool
	destination  string
	body         []byte
}

// delivered logs the answer of the subscriber to a notification.
func (nt notice) delivered(code int) {
	if nt.revocation {
		logger.CapifLog.Infof("API invoker %s notified of the revocation: %d", nt.subscriberId, code)
		return
	}
	logger.CapifLog.Infof("%s notified to %s (subscription %s): %d", nt.event, nt.subscriberId, nt.subscription, code)
}

// failed logs a failed attempt to deliver a notification.
func (nt notice) failed(attempt, attempts int, reason string) {
	if nt.revocation {
		logger.CapifLog.Warnf("API invoker %s not notified of the revocation, attempt %d of %d: %s",
			nt.subscriberId, attempt, attempts, reason)
		return
	}
	logger.CapifLog.Warnf("%s not notified to %s (subscription %s), attempt %d of %d: %s", nt.event,
		nt.subscriberId, nt.subscription, attempt, attempts, reason)
}

// discarded logs a notification discarded after the last attempt.
func (nt notice) discarded(attempts int) {
	if nt.revocation {
		logger.CapifLog.Warnf("Revocation notification to API invoker %s discarded after %d attempts",
			nt.subscriberId, attempts)
		return
	}
	logger.CapifLog.Warnf("%s notification to %s (subscription %s) discarded after %d attempts", nt.event,
		nt.subscriberId, nt.subscription, attempts)
}

// queue holds the notifications of one subscription.
type queue struct {
	mu        sync.Mutex
	items     []notice
	running   bool
	cancelled chan struct{}
}

func newQueue() *queue {
	return &queue{cancelled: make(chan struct{})}
}

func newNotifier(conf *factory.Notifications) (*Notifier, error) {
	timeout, err := conf.GetTimeout()
	if err != nil {
		return nil, err
	}
	retries, err := conf.GetRetries()
	if err != nil {
		return nil, err
	}
	n := &Notifier{timeout: timeout, retries: retries, clients: map[SubscriberKind]*http.Client{}}
	n.idle = sync.NewCond(&n.mu)
	for _, kind := range []SubscriberKind{SubscriberInvoker, SubscriberAef, SubscriberApiManagement} {
		n.clients[kind] = n.newClient(nil)
	}
	return n, nil
}

// newClient returns the HTTP client of one kind of subscriber, with the TLS
// configuration cfg: HTTP/1.1 only, the time for the response of each
// attempt, and only a 307 or a 308 to an https URI followed, once.
func (n *Notifier) newClient(cfg *tls.Config) *http.Client {
	if cfg == nil {
		cfg = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		cfg = cfg.Clone()
	}
	cfg.NextProtos = []string{"http/1.1"}
	return &http.Client{
		Timeout: n.timeout,
		Transport: &http.Transport{
			TLSClientConfig: cfg,
			// No HTTP/2 by ALPN: the notifications are in HTTP/1.1.
			TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
			MaxIdleConnsPerHost: 2,
			IdleConnTimeout:     90 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 1 || req.Response == nil ||
				(req.Response.StatusCode != http.StatusTemporaryRedirect &&
					req.Response.StatusCode != http.StatusPermanentRedirect) {
				return http.ErrUseLastResponse
			}
			if req.URL.Scheme != "https" {
				return errors.New("redirection to a URI that is not https")
			}
			return nil
		},
	}
}

// SetNotificationTLS sets the TLS of the notifications to a kind of
// subscriber: the client certificate of the CCF and the check of the
// subscriber as a server.
func (c *CCFContext) SetNotificationTLS(kind SubscriberKind, cfg *tls.Config) {
	n := c.notifier
	client := n.newClient(cfg)
	n.mu.Lock()
	defer n.mu.Unlock()
	n.clients[kind] = client
}

// WaitNotifications waits until no notification is pending (tests).
func (c *CCFContext) WaitNotifications() {
	n := c.notifier
	n.mu.Lock()
	defer n.mu.Unlock()
	for n.active > 0 {
		n.idle.Wait()
	}
}

// enqueue adds a notification to the queue of its subscription and starts
// its delivery when it is not running.
func (n *Notifier) enqueue(q *queue, nt notice) {
	q.mu.Lock()
	defer q.mu.Unlock()
	select {
	case <-q.cancelled:
		return
	default:
	}
	q.items = append(q.items, nt)
	if q.running {
		return
	}
	q.running = true
	n.mu.Lock()
	n.active++
	n.mu.Unlock()
	go n.drain(q)
}

// cancel drops the notifications of a queue, also between two attempts.
func (n *Notifier) cancel(q *queue) {
	q.mu.Lock()
	defer q.mu.Unlock()
	select {
	case <-q.cancelled:
	default:
		close(q.cancelled)
	}
	q.items = nil
}

// drain delivers the notifications of a queue in order, while there is any.
func (n *Notifier) drain(q *queue) {
	for {
		q.mu.Lock()
		if len(q.items) == 0 {
			q.running = false
			q.mu.Unlock()
			break
		}
		nt := q.items[0]
		q.items = q.items[1:]
		q.mu.Unlock()
		n.deliver(q, nt)
	}
	n.mu.Lock()
	n.active--
	if n.active == 0 {
		n.idle.Broadcast()
	}
	n.mu.Unlock()
}

// deliver posts a notification: any 2xx is received; after an error or
// another status, it tries again 1 s, 3 s... later, and discards the
// notification after the last attempt.
func (n *Notifier) deliver(q *queue, nt notice) {
	attempts := n.retries + 1
	delay := notifyRetryBase
	var reason string
	for i := 1; i <= attempts; i++ {
		if i > 1 {
			select {
			case <-time.After(delay):
			case <-q.cancelled:
				return
			}
			delay *= 3
		}
		select {
		case <-q.cancelled:
			return
		default:
		}
		code, err := n.post(nt)
		if err == nil && code >= 200 && code < 300 {
			nt.delivered(code)
			return
		}
		if err != nil {
			reason = err.Error()
		} else {
			reason = strconv.Itoa(code)
		}
		nt.failed(i, attempts, reason)
	}
	nt.discarded(attempts)
}

// post sends one attempt and returns the status of the answer.
func (n *Notifier) post(nt notice) (int, error) {
	n.mu.Lock()
	client := n.clients[nt.kind]
	n.mu.Unlock()
	req, err := http.NewRequest(http.MethodPost, nt.destination, bytes.NewReader(nt.body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	rsp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	// The body is read, so that the connection is kept.
	_, _ = io.Copy(io.Discard, io.LimitReader(rsp.Body, 64<<10))
	_ = rsp.Body.Close()
	return rsp.StatusCode, nil
}
