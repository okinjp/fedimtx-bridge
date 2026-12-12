// Package gate decides whether an upstream account may sign in (spec 6):
// the target-server policy (open or allowlist, deny list always on) and the
// abuse gates for new people (bots, young accounts, creation rate limits).
package gate

import (
	"context"
	"strings"
	"sync"
	"time"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/identity"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/oidc"
)

// Config mirrors the [servers] and [gates] sections. Zero disables a limit.
type Config struct {
	Allowlist     bool     // only hosts in Allow may sign in
	Allow         []string // host or "*.suffix"
	Deny          []string // always applied
	RejectBots    bool
	MinAgeDays    int
	PerHostPerDay int
	GlobalPerHour int
}

// Gate is safe for concurrent use. Counters live in memory: losing them on a
// restart is acceptable (spec 6).
type Gate struct {
	cfg  Config
	now  func() time.Time
	mu   sync.Mutex
	host map[string]map[string]time.Time // host -> sub -> first seen in window
	all  map[string]time.Time            // sub -> first seen in window
}

func New(cfg Config) *Gate {
	return &Gate{cfg: cfg, now: time.Now, host: map[string]map[string]time.Time{}, all: map[string]time.Time{}}
}

// WithClock is for tests.
func (g *Gate) WithClock(now func() time.Time) *Gate { g.now = now; return g }

func match(patterns []string, host string) bool {
	for _, p := range patterns {
		p = strings.ToLower(p)
		if suf, ok := strings.CutPrefix(p, "*."); ok {
			if strings.HasSuffix(host, "."+suf) {
				return true
			}
		} else if p == host {
			return true
		}
	}
	return false
}

// HostAllowed is the server policy alone; the resolver uses it before
// sending anyone upstream.
func (g *Gate) HostAllowed(host string) error {
	if match(g.cfg.Deny, host) {
		return &oidc.UserError{Msg: "このサーバーからはログインできません。"}
	}
	if g.cfg.Allowlist && !match(g.cfg.Allow, host) {
		return &oidc.UserError{Msg: "このサーバーからのログインは受け付けていません。"}
	}
	return nil
}

// Check applies everything. newPerson says whether this login would create
// a person (always true in stateless mode, which cannot tell).
func (g *Gate) Check(ctx context.Context, id identity.Identity, sub string, newPerson bool) error {
	return g.check(ctx, id, sub, newPerson, true)
}

// Peek is Check without consuming a creation-rate slot: the register
// confirmation asks it before showing the prompt, so declining (or
// being refused later) does not spend the slot. The real Check at
// creation time remains the decision.
func (g *Gate) Peek(ctx context.Context, id identity.Identity, sub string) error {
	return g.check(ctx, id, sub, true, false)
}

func (g *Gate) check(_ context.Context, id identity.Identity, sub string, newPerson, consume bool) error {
	if err := g.HostAllowed(id.Host); err != nil {
		return err
	}
	if !newPerson {
		return nil
	}
	if g.cfg.RejectBots && id.Bot {
		return &oidc.UserError{Msg: "bot アカウントではログインできません。"}
	}
	if g.cfg.MinAgeDays > 0 && !id.CreatedAt.IsZero() &&
		g.now().Sub(id.CreatedAt) < time.Duration(g.cfg.MinAgeDays)*24*time.Hour {
		return &oidc.UserError{Msg: "作成から日の浅いアカウントではまだログインできません。しばらくしてからお試しください。"}
	}
	return g.count(id.Host, sub, consume)
}

// RateError is a creation-rate refusal. PerHost says the host's own
// window filled, which in DB modes also holds the host for admin approval
// (spec 6); the global window only refuses this attempt.
type RateError struct {
	PerHost bool
	Msg     string
}

func (e *RateError) Error() string { return e.Msg }

// count admits sub unless a window is full. The same sub is counted once
// per window, so someone signing in again is not a second creation.
func (g *Gate) count(host, sub string, consume bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	day, hour := 24*time.Hour, time.Hour
	hs := g.host[host]
	if hs == nil {
		hs = map[string]time.Time{}
		g.host[host] = hs
	}
	prune(hs, now, day)
	prune(g.all, now, hour)
	_, seenHost := hs[sub]
	_, seenAll := g.all[sub]
	if !seenHost && g.cfg.PerHostPerDay > 0 && len(hs) >= g.cfg.PerHostPerDay {
		return &RateError{PerHost: true, Msg: "このサーバーからの新規登録が混み合っています。時間をおいてお試しください。"}
	}
	if !seenAll && g.cfg.GlobalPerHour > 0 && len(g.all) >= g.cfg.GlobalPerHour {
		return &RateError{Msg: "新規登録が混み合っています。時間をおいてお試しください。"}
	}
	if consume && !seenHost {
		hs[sub] = now
	}
	if consume && !seenAll {
		g.all[sub] = now
	}
	return nil
}

// ResetHost clears a host's creation window. Admin approval of a held
// host uses it, so approval actually lets new people in instead of the
// still-full window holding the host again at once (spec 6).
func (g *Gate) ResetHost(host string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.host, host)
}

func prune(m map[string]time.Time, now time.Time, window time.Duration) {
	for k, t := range m {
		if now.Sub(t) >= window {
			delete(m, k)
		}
	}
}
