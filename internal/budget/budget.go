// Package budget caps how many upstream operations the bridge runs at
// once, overall and per host (spec 6). The login endpoints are reachable
// without authentication, and one request there can turn into several
// upstream requests (a WebFinger lookup, a host probe, an app
// registration), so the amount of work sent upstream needs a ceiling
// that does not depend on who is asking. Callers acquire a slot only
// when they are actually about to call upstream: a login served from
// cache acquires nothing and is never refused here.
//
// Acquisition never queues. When the budget is full the caller is
// refused at once with ErrBusy and the user is told to retry shortly;
// queueing would only hold connections open and let a flood build up
// work that all lands upstream at once when it drains.
//
// A Limiter is per process. With several nodes the effective ceiling
// is the configured values times the node count.
package budget

import (
	"errors"
	"strings"
	"sync"
)

// ErrBusy is returned when no slot is free. It is a refusal to start
// upstream work, not an upstream failure: nothing was sent, so callers
// must not record it as one (no cache invalidation, no failure backoff).
var ErrBusy = errors.New("budget: too many upstream operations in flight")

// Limiter is a non-blocking counting semaphore with a global limit and
// a per-host limit. A limit of 0 or less means that dimension is
// unlimited. The zero Limiter is unlimited; use New to set limits.
type Limiter struct {
	global  int
	perHost int

	mu    sync.Mutex
	inUse int
	hosts map[string]int
}

// New returns a Limiter with the given limits (spec 6 defaults are
// chosen by the caller from configuration).
func New(global, perHost int) *Limiter {
	return &Limiter{global: global, perHost: perHost, hosts: map[string]int{}}
}

// Acquire takes one slot for host, or returns ErrBusy immediately when
// the global or the per-host limit is already reached. The returned
// release frees the slot and is safe to call more than once. A nil
// Limiter is unlimited, so components can treat the budget as optional.
func (l *Limiter) Acquire(host string) (release func(), err error) {
	if l == nil {
		return func() {}, nil
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	l.mu.Lock()
	if l.global > 0 && l.inUse >= l.global {
		l.mu.Unlock()
		return nil, ErrBusy
	}
	if l.perHost > 0 && l.hosts[host] >= l.perHost {
		l.mu.Unlock()
		return nil, ErrBusy
	}
	if l.hosts == nil {
		l.hosts = map[string]int{}
	}
	l.inUse++
	l.hosts[host]++
	l.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			l.inUse--
			if l.hosts[host] <= 1 {
				delete(l.hosts, host)
			} else {
				l.hosts[host]--
			}
			l.mu.Unlock()
		})
	}, nil
}

// InUse reports how many slots are taken, overall and for host. It is
// for tests and diagnostics; admission decisions belong to Acquire.
func (l *Limiter) InUse(host string) (global, forHost int) {
	if l == nil {
		return 0, 0
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.inUse, l.hosts[host]
}
