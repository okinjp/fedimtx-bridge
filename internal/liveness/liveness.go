// Package liveness is the periodic upstream check of DB modes (spec 8):
// once a day plus jitter, serial per host, rate limited, distributed
// between nodes by the store's claim (SKIP LOCKED on postgres). It records
// death and revival; the account service then applies the on_dead policy
// to the Matrix side (spec 9).
package liveness

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/identity"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/oidc"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/store"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/upstream/mastodon"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/upstream/misskey"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/upstream/uphttp"
)

// Checker runs liveness checks against stored upstream tokens.
type Checker struct {
	Store *store.Store
	HTTP  *http.Client
	// GracePeriod is how long a host may stay unreachable before its
	// accounts count as dead/host_gone (spec 8).
	GracePeriod time.Duration
	// Interval is the base period (24h) and Jitter the per-account
	// spread added on top, so a host does not come due all at once.
	Interval time.Duration
	Jitter   time.Duration
	// HostDelay spaces requests to one host; MaxHosts bounds how many
	// hosts are checked in parallel. Within a host checks are serial.
	HostDelay time.Duration
	MaxHosts  int
	Batch     int
	// Recompute refreshes a person's active/dead state after a check.
	Recompute func(ctx context.Context, sub string) error
	// Reconcile sweeps every person (on_dead policy changes, missed
	// Matrix calls). Run at startup and then at most hourly; the
	// per-account Recompute above is what reacts to a fresh death.
	Reconcile         func(ctx context.Context) error
	ReconcileInterval time.Duration
	lastReconcile     time.Time
	Now               func() time.Time
	// BaseURL overrides the API base for tests.
	BaseURL func(a store.Account) string
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Checker) base(a store.Account) string {
	if c.BaseURL != nil {
		return c.BaseURL(a)
	}
	host := a.APIHost
	if host == "" {
		host = a.Host
	}
	return "https://" + host
}

func (c *Checker) target(a store.Account) oidc.Target {
	return oidc.Target{Method: a.Method, Host: a.Host, APIHost: a.APIHost, AuthURL: a.AuthURL, TokenURL: a.TokenURL}
}

// Run checks on a ticker until ctx ends. Claims make several nodes safe:
// each account is taken by one node at a time (spec 8).
func (c *Checker) Run(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		if n, err := c.RunOnce(ctx); err != nil {
			if ctx.Err() == nil {
				slog.Warn("liveness run failed", "err", err)
			}
		} else if n > 0 {
			slog.Info("liveness checked", "accounts", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// RunOnce claims due accounts and checks them, serial per host.
func (c *Checker) RunOnce(ctx context.Context) (int, error) {
	// Prune the audit log to 90 days (spec 12) along the way.
	_ = c.Store.PruneAudit(ctx, c.now().AddDate(0, 0, -90))
	interval, jitter, batch := c.Interval, c.Jitter, c.Batch
	if interval == 0 {
		interval = 24 * time.Hour
	}
	if jitter == 0 {
		jitter = 4 * time.Hour
	}
	if batch == 0 {
		batch = 500
	}
	due, err := c.Store.ClaimDue(ctx, c.now().Add(-interval), jitter, batch, 15*time.Minute)
	if err != nil {
		return 0, err
	}
	byHost := map[string][]store.Account{}
	for _, a := range due {
		host := a.APIHost
		if host == "" {
			host = a.Host
		}
		byHost[host] = append(byHost[host], a)
	}
	maxHosts := c.MaxHosts
	if maxHosts <= 0 {
		maxHosts = 4
	}
	sem := make(chan struct{}, maxHosts)
	var wg sync.WaitGroup
	for _, accts := range byHost {
		wg.Add(1)
		go func(accts []store.Account) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			for i, a := range accts {
				if ctx.Err() != nil {
					return
				}
				if i > 0 && c.HostDelay > 0 {
					select {
					case <-ctx.Done():
						return
					case <-time.After(c.HostDelay):
					}
				}
				c.checkOne(ctx, a)
			}
		}(accts)
	}
	wg.Wait()
	if c.Reconcile != nil {
		interval := c.ReconcileInterval
		if interval == 0 {
			interval = time.Hour
		}
		if c.lastReconcile.IsZero() || c.now().Sub(c.lastReconcile) >= interval {
			c.lastReconcile = c.now()
			if err := c.Reconcile(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("on_dead reconcile failed", "err", err)
			}
		}
	}
	return len(due), nil
}

func (c *Checker) checkOne(ctx context.Context, a store.Account) {
	res := c.Probe(ctx, a)
	res.GracePeriod = c.GracePeriod
	after, err := c.Store.ApplyCheck(ctx, a.Host, a.ID, res)
	if err != nil {
		slog.Warn("liveness record failed", "acct", a.Acct, "err", err)
		return
	}
	if res.Outcome == "dead" && a.DeadReason == "" {
		slog.Info("upstream account dead", "acct", a.Acct, "reason", res.DeadReason)
		_ = c.Store.Audit(ctx, "account_dead", a.PersonSub, a.Acct, res.DeadReason)
	}
	if after != nil && after.DeadReason == "host_gone" && a.DeadReason == "" {
		slog.Info("upstream host gone past grace", "acct", a.Acct)
		_ = c.Store.Audit(ctx, "account_dead", a.PersonSub, a.Acct, "host_gone")
	}
	if res.Outcome == "unlinked" {
		_ = c.Store.Audit(ctx, "account_unlinked", a.PersonSub, a.Acct, "")
	}
	if c.Recompute != nil {
		if err := c.Recompute(ctx, a.PersonSub); err != nil {
			slog.Warn("person state recompute failed", "err", err)
		}
	}
}

// Probe asks one upstream server whether the account still stands and
// returns the verdict to record (spec 8 tables). It never treats a host
// failure as an account death.
func (c *Checker) Probe(ctx context.Context, a store.Account) store.CheckResult {
	if a.Software == "mastodon" {
		return c.probeMastodon(ctx, a)
	}
	return c.probeMisskey(ctx, a)
}

// heldFor classifies a transport/status failure: connection failures and
// 5xx count toward the host-gone grace; 429 and other statuses only hold.
func heldFor(err error) store.CheckResult {
	var se *uphttp.StatusError
	if errors.As(err, &se) {
		return store.CheckResult{Outcome: "held", HostGone: se.Status >= 500}
	}
	return store.CheckResult{Outcome: "held", HostGone: true}
}

func (c *Checker) probeMisskey(ctx context.Context, a store.Account) store.CheckResult {
	base := c.base(a)
	var u misskey.User
	err := uphttp.PostJSON(ctx, c.HTTP, base+"/api/i", map[string]string{"i": a.Token}, &u)
	if err == nil {
		if u.IsDeleted {
			return store.CheckResult{Outcome: "dead", DeadReason: "deleted"}
		}
		if id, ierr := u.Identity(c.target(a)); ierr == nil && id.ID == a.ID {
			return store.CheckResult{Outcome: "alive", Profile: &id}
		}
		return store.CheckResult{Outcome: "held"}
	}
	var se *uphttp.StatusError
	if !errors.As(err, &se) {
		return heldFor(err)
	}
	switch se.Code {
	case "YOUR_ACCOUNT_SUSPENDED":
		return store.CheckResult{Outcome: "dead", DeadReason: "suspended"}
	case "PERMISSION_DENIED":
		// Zero-permission MiAuth token: the suspension check runs before
		// the permission check, so reaching here means alive (spec 8).
		// Refresh the profile from the public endpoint when possible.
		if prof, ok := c.misskeyPublicProfile(ctx, a); ok {
			return store.CheckResult{Outcome: "alive", Profile: prof}
		}
		return store.CheckResult{Outcome: "alive"}
	case "AUTHENTICATION_FAILED":
		// Token gone. Public lookup tells unlinked from deleted; after a
		// token dies a later suspension looks the same, recorded deleted.
		var pub misskey.User
		perr := uphttp.PostJSON(ctx, c.HTTP, base+"/api/users/show", map[string]string{"userId": a.ID}, &pub)
		if perr == nil {
			if pub.IsDeleted {
				return store.CheckResult{Outcome: "dead", DeadReason: "deleted"}
			}
			return store.CheckResult{Outcome: "unlinked"}
		}
		var pse *uphttp.StatusError
		if errors.As(perr, &pse) && pse.Code == "NO_SUCH_USER" {
			return store.CheckResult{Outcome: "dead", DeadReason: "deleted"}
		}
		return heldFor(perr)
	}
	return heldFor(err)
}

func (c *Checker) misskeyPublicProfile(ctx context.Context, a store.Account) (*identity.Identity, bool) {
	var u misskey.User
	if err := uphttp.PostJSON(ctx, c.HTTP, c.base(a)+"/api/users/show", map[string]string{"userId": a.ID}, &u); err != nil {
		return nil, false
	}
	id, err := u.Identity(c.target(a))
	if err != nil || id.ID != a.ID {
		return nil, false
	}
	return &id, true
}

func (c *Checker) probeMastodon(ctx context.Context, a store.Account) store.CheckResult {
	base := c.base(a)
	var acc mastodon.Account
	err := uphttp.Get(ctx, c.HTTP, base+"/api/v1/accounts/verify_credentials?allow_nonfunctional=true", a.Token, &acc)
	if err == nil {
		if acc.State != nil && !acc.State.Functional {
			switch {
			case acc.State.ErrorCode == "memorial":
				return store.CheckResult{Outcome: "dead", DeadReason: "memorial"}
			case acc.State.ErrorCode == "login_disabled":
				return store.CheckResult{Outcome: "dead", DeadReason: "suspended"}
			default: // pending_*, 2fa_required, unknown: hold
				return store.CheckResult{Outcome: "held"}
			}
		}
		id, ierr := acc.Identity(c.target(a))
		if ierr != nil || id.ID != a.ID {
			return store.CheckResult{Outcome: "held"}
		}
		// Mastodon has no updated_at: stamp when the profile changed.
		id.UpdatedAt = a.Profile.UpdatedAt
		old, fresh := a.Profile, id
		old.UpdatedAt, fresh.UpdatedAt = time.Time{}, time.Time{}
		old.Token, fresh.Token = "", ""
		if old != fresh {
			id.UpdatedAt = c.now()
		}
		return store.CheckResult{Outcome: "alive", Profile: &id}
	}
	var se *uphttp.StatusError
	if !errors.As(err, &se) {
		return heldFor(err)
	}
	switch se.Status {
	case http.StatusUnauthorized:
		return store.CheckResult{Outcome: "unlinked"}
	case http.StatusForbidden:
		// Frozen or deleted; the public lookup tells which (spec 8).
		var pub mastodon.Account
		lookup := base + "/api/v1/accounts/lookup?acct=" + url.QueryEscape(a.Username)
		perr := uphttp.Get(ctx, c.HTTP, lookup, "", &pub)
		if perr == nil {
			switch {
			case pub.Memorial:
				return store.CheckResult{Outcome: "dead", DeadReason: "memorial"}
			case pub.Suspended:
				return store.CheckResult{Outcome: "dead", DeadReason: "suspended"}
			default:
				return store.CheckResult{Outcome: "held"}
			}
		}
		var pse *uphttp.StatusError
		if errors.As(perr, &pse) {
			switch pse.Status {
			case http.StatusNotFound:
				return store.CheckResult{Outcome: "dead", DeadReason: "deleted"}
			case http.StatusUnauthorized:
				// Lookup closed too: reason unknown, record the
				// reversible side (suspended), per spec 8.
				return store.CheckResult{Outcome: "dead", DeadReason: "suspended"}
			}
		}
		return heldFor(perr)
	}
	if strings.Contains(se.Code, "disabled") {
		return store.CheckResult{Outcome: "held"}
	}
	return heldFor(err)
}
