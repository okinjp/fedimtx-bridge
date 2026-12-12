// Package resolve turns what a user typed into an upstream login target,
// using fediprobe for detection (spec 3) and the server policy (spec 6).
package resolve

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"gitlab.com/okin-jp-group/fediprobe"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/budget"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/netguard"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/oidc"
)

// Defaults for the upstream-work guards (spec 6). The WebFinger cache
// holds a personal account's acct-to-host mapping, so it is short and
// memory-only. Invalidate is rate limited per host so a failing login
// cannot force a full re-probe on every attempt.
const (
	DefaultWebFingerTTL       = 5 * time.Minute
	DefaultInvalidateInterval = 15 * time.Minute
	// maxWebFingerEntries bounds the cache: distinct accts are
	// attacker-controlled input, so the map must not grow without limit
	// inside one TTL window.
	maxWebFingerEntries = 4096
)

// Resolver implements oidc.Resolver.
type Resolver struct {
	Prober *fediprobe.Prober
	Probe  *fediprobe.Resolver
	Policy func(host string) error // the server policy; nil allows all
	// Budget caps concurrent upstream work (spec 6); nil is unlimited.
	// A slot is taken only for a WebFinger lookup that misses the cache
	// or a probe that is actually due, never for a cached answer.
	Budget *budget.Limiter
	// WebFingerTTL is how long an acct-to-host answer is kept.
	// Zero means DefaultWebFingerTTL.
	WebFingerTTL time.Duration
	// InvalidateInterval is the least time between two accepted
	// invalidations of one host. Zero means DefaultInvalidateInterval.
	InvalidateInterval time.Duration
	// Lookup asks WebFinger which server hosts an account; nil uses
	// Prober.LookupAccountHost. It is a field so tests can count calls.
	Lookup func(ctx context.Context, user, host string) (string, error)
	// Now is the clock for the caches; nil means time.Now.
	Now func() time.Time

	mu             sync.Mutex
	wfCache        map[string]wfEntry
	wfFlights      map[string]*wfFlight
	probeFlights   map[string]*probeFlight
	lastInvalidate map[string]time.Time

	// probeCall runs fediprobe's Resolve; nil means Probe.Resolve.
	// A field so tests can count and block probes.
	probeCall func(ctx context.Context, server string) (fediprobe.Server, error)
}

type probeFlight struct {
	done   chan struct{}
	server fediprobe.Server
	err    error
}

// wfEntry is one cached WebFinger answer. err is set for the negative
// answers that are cached (not known, non-public); temporary failures
// are never stored.
type wfEntry struct {
	host    string
	err     error
	expires time.Time
}

type wfFlight struct {
	done chan struct{}
	host string
	err  error
}

func (r *Resolver) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Resolver) webFingerTTL() time.Duration {
	if r.WebFingerTTL > 0 {
		return r.WebFingerTTL
	}
	return DefaultWebFingerTTL
}

// New returns a Resolver over an in-memory fediprobe store. privateHosts
// are the exact host names that may resolve to non-public addresses
// (servers.allow_private_hosts, spec 7); empty refuses every non-public
// address.
func New(userAgent string, policy func(string) error, privateHosts []string) *Resolver {
	p := fediprobe.New(oidc.ProbeTimeout, userAgent)
	// fediprobe's own AllowPrivate is blanket, so it stays off. Instead the
	// prober's dialer is replaced with the bridge's per-host guard: every
	// connection the probe makes — the probed host, a WebFinger redirect, a
	// metadata document on another host — is checked against the list by
	// the host name it is for. A refusal is reported as fediprobe's
	// ErrNonPublic so its callers keep their meaning.
	if tr, ok := p.Client.Transport.(*http.Transport); ok {
		dial := netguard.DialContext(netguard.Options{PrivateHosts: privateHosts})
		tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := dial(ctx, network, address)
			if errors.Is(err, netguard.ErrRefused) {
				return nil, fmt.Errorf("%w: %w", fediprobe.ErrNonPublic, err)
			}
			return conn, err
		}
		tr.Proxy = nil
	}
	return &Resolver{Prober: p, Probe: fediprobe.NewResolver(p, &fediprobe.MemoryStore{}), Policy: policy}
}

// methods maps fediprobe sign-in methods to the bridge's, in spec order.
var methods = map[string]string{
	fediprobe.AuthMiAuth:        "miauth",
	fediprobe.AuthMisskeyOAuth2: "misskey-oauth2",
	fediprobe.AuthMastodonOAuth: "mastodon",
}

var rank = map[string]int{"miauth": 0, "misskey-oauth2": 1, "mastodon": 2}

func ue(msg string) error { return &oidc.UserError{Msg: msg} }

func (r *Resolver) Resolve(ctx context.Context, input string) (oidc.Target, error) {
	in, err := fediprobe.ParseInput(input)
	if err != nil || in.Scheme == "http" {
		return oidc.Target{}, ue("アカウント(@user@example.com)かサーバー名を入力してください。")
	}
	if r.Policy != nil {
		if err := r.Policy(in.Host); err != nil {
			return oidc.Target{}, err
		}
	}
	// An acct may name a domain served elsewhere (Mastodon LOCAL_DOMAIN and
	// WEB_DOMAIN): go to the server WebFinger names.
	server := in.Host
	if in.Username != "" {
		h, err := r.LookupAccountHost(ctx, in.Username, in.Host)
		switch {
		case errors.Is(err, budget.ErrBusy):
			// Refused before anything was sent upstream; this is not a
			// WebFinger answer, so it must not fall back to in.Host and
			// probe that instead.
			return oidc.Target{}, err
		case errors.Is(err, fediprobe.ErrNonPublic):
			return oidc.Target{}, ue("このサーバーにはログインできません。")
		case err == nil && h != in.Host:
			if r.Policy != nil {
				if err := r.Policy(h); err != nil {
					return oidc.Target{}, err
				}
			}
			server = h
		}
	}
	s, err := r.probe(ctx, server)
	if errors.Is(err, fediprobe.ErrNonPublic) {
		return oidc.Target{}, ue("このサーバーにはログインできません。")
	}
	if err != nil {
		return oidc.Target{}, err
	}
	if s.Status != fediprobe.StatusOK {
		return oidc.Target{}, ue("サーバーが応答しませんでした。時間をおいてお試しください。")
	}
	if s.RedirectTo != "" && s.API == "" {
		return oidc.Target{}, ue("このサーバーは " + s.RedirectTo + " に移っているようです。そちらを入力してください。")
	}
	t, ok := pick(s)
	if !ok {
		return oidc.Target{}, ue("このサーバーの方式には対応していません(Misskey と Mastodon に対応しています)。")
	}
	t.Username = in.Username
	// The canonical host is settled after login (Canonical); until then it
	// is the server.
	return t, nil
}

// pick chooses MiAuth > Misskey OAuth2 > Mastodon among what the host offers,
// including its secondary API.
func pick(s fediprobe.Server) (oidc.Target, bool) {
	best := -1
	var t oidc.Target
	try := func(signIn []string, o *fediprobe.OAuthServer) {
		for _, m := range signIn {
			b, ok := methods[m]
			if !ok || (best >= 0 && rank[b] >= best) {
				continue
			}
			c := oidc.Target{Method: b, Host: s.Host}
			if b != "miauth" {
				if o == nil || o.AuthorizationEndpoint == "" || o.TokenEndpoint == "" {
					continue
				}
				if b == "misskey-oauth2" && !o.PKCES256 {
					continue
				}
				c.AuthURL, c.TokenURL = o.AuthorizationEndpoint, o.TokenEndpoint
			}
			best, t = rank[b], c
		}
	}
	try(s.SignIn, s.OAuth)
	if s.Secondary != nil {
		try(s.Secondary.SignIn, s.Secondary.OAuth)
	}
	return t, best >= 0
}

// LookupAccountHost is fediprobe's WebFinger acct-to-host lookup with
// the bridge's short cache, singleflight and upstream budget in front
// of it (spec 6). fediprobe deliberately caches nothing here, and the
// answer names a personal account's server, so the cache is node
// memory only and lives for WebFingerTTL (default 5 minutes).
//
// Cached: a found host, and the negative answers "not known" and
// "non-public", all for the same TTL. Not cached: temporary failures
// (429, 5xx, network), so a recovering host is asked again next time,
// and budget refusals, which sent nothing upstream. Concurrent lookups
// of one acct share one upstream call; only the leader takes a budget
// slot, and a cache hit takes none.
func (r *Resolver) LookupAccountHost(ctx context.Context, user, host string) (string, error) {
	return r.lookupAccountHost(ctx, user, host, true)
}

// LookupAccountHostUnderBudget is LookupAccountHost for a caller that
// already holds a budget slot covering this lookup (the callback's
// slot covers the canonical-host check, spec 6). The cache and
// singleflight still apply; only the second slot is skipped, so a
// per-host limit of 1 cannot make a login refuse itself.
func (r *Resolver) LookupAccountHostUnderBudget(ctx context.Context, user, host string) (string, error) {
	return r.lookupAccountHost(ctx, user, host, false)
}

func (r *Resolver) lookupAccountHost(ctx context.Context, user, host string, acquire bool) (string, error) {
	key := strings.ToLower(user) + "@" + strings.TrimSuffix(strings.ToLower(host), ".")
	r.mu.Lock()
	if e, ok := r.wfCache[key]; ok && r.now().Before(e.expires) {
		r.mu.Unlock()
		return e.host, e.err
	}
	if fl, ok := r.wfFlights[key]; ok {
		r.mu.Unlock()
		select {
		case <-fl.done:
			return fl.host, fl.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if r.wfFlights == nil {
		r.wfFlights = map[string]*wfFlight{}
	}
	fl := &wfFlight{done: make(chan struct{})}
	r.wfFlights[key] = fl
	r.mu.Unlock()

	fl.host, fl.err = r.lookupUpstream(ctx, user, host, acquire)

	r.mu.Lock()
	delete(r.wfFlights, key)
	if cacheableWebFinger(fl.err) {
		r.storeWebFingerLocked(key, wfEntry{
			host: fl.host, err: fl.err, expires: r.now().Add(r.webFingerTTL()),
		})
	}
	r.mu.Unlock()
	close(fl.done)
	return fl.host, fl.err
}

func cacheableWebFinger(err error) bool {
	return err == nil ||
		errors.Is(err, fediprobe.ErrAccountHostUnknown) ||
		errors.Is(err, fediprobe.ErrNonPublic)
}

func (r *Resolver) lookupUpstream(ctx context.Context, user, host string, acquire bool) (string, error) {
	if acquire {
		release, err := r.Budget.Acquire(host)
		if err != nil {
			return "", err
		}
		defer release()
	}
	lookup := r.Lookup
	if lookup == nil {
		lookup = r.Prober.LookupAccountHost
	}
	return lookup(ctx, user, host)
}

// storeWebFingerLocked inserts e, keeping the cache bounded: expired
// entries go first, then the one expiring soonest.
func (r *Resolver) storeWebFingerLocked(key string, e wfEntry) {
	if r.wfCache == nil {
		r.wfCache = map[string]wfEntry{}
	}
	if _, ok := r.wfCache[key]; !ok && len(r.wfCache) >= maxWebFingerEntries {
		now := r.now()
		for k, v := range r.wfCache {
			if !now.Before(v.expires) {
				delete(r.wfCache, k)
			}
		}
		if len(r.wfCache) >= maxWebFingerEntries {
			oldest, first := "", true
			for k, v := range r.wfCache {
				if first || v.expires.Before(r.wfCache[oldest].expires) {
					oldest, first = k, false
				}
			}
			delete(r.wfCache, oldest)
		}
	}
	r.wfCache[key] = e
}

// probe resolves server through fediprobe, taking a budget slot only
// when the stored record is actually due a probe or a NodeInfo check.
// A fresh record is served from cache with no upstream call and no
// slot, so logins from a known large server are never refused here.
// Concurrent resolves of one host share one flight (fediprobe would
// share the probe itself anyway), so only the leader can take a slot
// and waiters hold nothing while they wait.
func (r *Resolver) probe(ctx context.Context, server string) (fediprobe.Server, error) {
	r.mu.Lock()
	if fl, ok := r.probeFlights[server]; ok {
		r.mu.Unlock()
		select {
		case <-fl.done:
			return fl.server, fl.err
		case <-ctx.Done():
			return fediprobe.Server{}, ctx.Err()
		}
	}
	if r.probeFlights == nil {
		r.probeFlights = map[string]*probeFlight{}
	}
	fl := &probeFlight{done: make(chan struct{})}
	r.probeFlights[server] = fl
	r.mu.Unlock()

	fl.server, fl.err = r.probeUpstream(ctx, server)

	r.mu.Lock()
	delete(r.probeFlights, server)
	r.mu.Unlock()
	close(fl.done)
	return fl.server, fl.err
}

func (r *Resolver) probeUpstream(ctx context.Context, server string) (fediprobe.Server, error) {
	if r.probeDue(ctx, server) {
		release, err := r.Budget.Acquire(server)
		if err != nil {
			return fediprobe.Server{}, err
		}
		defer release()
	}
	if r.probeCall != nil {
		return r.probeCall(ctx, server)
	}
	return r.Probe.Resolve(ctx, server)
}

// probeDue peeks at the stored record the way fediprobe's Resolve will:
// due means Resolve is about to ask the host. A store error counts as
// due, so the slot is taken and Resolve surfaces the error itself. The
// peek and the resolve are not atomic; an invalidation landing between
// them can start one probe without a slot, which the invalidation rate
// limit below keeps rare.
func (r *Resolver) probeDue(ctx context.Context, server string) bool {
	rec, err := r.Probe.Store.Get(ctx, server)
	if err != nil {
		return true
	}
	now := r.now()
	if r.Probe.Now != nil {
		now = r.Probe.Now()
	}
	probe, nodeInfo := r.Probe.Policy.Due(rec, now)
	return probe || nodeInfo
}

// Invalidate tells fediprobe the record for host was wrong, so the next
// login probes again. It is accepted at most once per
// InvalidateInterval per host (default 15 minutes): without that, a
// login that keeps failing after detection (for example an app
// registration that keeps being refused) would invalidate on every
// attempt and turn each unauthenticated request into a full re-probe.
// The first invalidation after a quiet period always goes through, so
// a genuinely changed host is still picked up at once.
func (r *Resolver) Invalidate(ctx context.Context, host, reason string) {
	interval := r.InvalidateInterval
	if interval <= 0 {
		interval = DefaultInvalidateInterval
	}
	key := strings.TrimSuffix(strings.ToLower(host), ".")
	now := r.now()
	r.mu.Lock()
	if last, ok := r.lastInvalidate[key]; ok && now.Sub(last) < interval {
		r.mu.Unlock()
		slog.Info("fediprobe invalidate suppressed (rate limit)", "host", host)
		return
	}
	if r.lastInvalidate == nil {
		r.lastInvalidate = map[string]time.Time{}
	}
	if _, ok := r.lastInvalidate[key]; !ok && len(r.lastInvalidate) >= maxWebFingerEntries {
		for k, v := range r.lastInvalidate {
			if now.Sub(v) >= interval {
				delete(r.lastInvalidate, k)
			}
		}
		if len(r.lastInvalidate) >= maxWebFingerEntries {
			oldest, first := "", true
			for k, v := range r.lastInvalidate {
				if first || v.Before(r.lastInvalidate[oldest]) {
					oldest, first = k, false
				}
			}
			delete(r.lastInvalidate, oldest)
		}
	}
	r.lastInvalidate[key] = now
	r.mu.Unlock()
	if err := r.Probe.Invalidate(ctx, host, reason); err != nil {
		slog.Warn("fediprobe invalidate", "host", host, "err", err)
	}
}
