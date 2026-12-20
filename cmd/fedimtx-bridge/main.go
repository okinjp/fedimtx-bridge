// Command fedimtx-bridge runs the Fediverse-to-OIDC bridge.
//
//	fedimtx-bridge serve -config /etc/fedimtx-bridge/config.toml
//	fedimtx-bridge keygen -out signing-2027-01.pem     # RS256 signing key
//	fedimtx-bridge secretgen -out sub.key              # 32-byte symmetric key
//	fedimtx-bridge check -config config.toml           # load and validate only
//	fedimtx-bridge whois @user@host                    # sub + associate line
//	fedimtx-bridge associate @user@host @mxid:server   # pre-assign before first login
//	fedimtx-bridge oauth-delete @mxid:server          # delete OAuth sessions (not the link)
//	fedimtx-bridge held list | held approve <host>     # held hosts (spec 6)
//	fedimtx-bridge set-matrix-user @user@host @mxid:server
//	fedimtx-bridge unlock @user@host                   # undo a bridge lock
//	fedimtx-bridge revoke-sessions @user@host          # invalidate bridge sessions
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/okinjp/fedimtx-bridge/internal/account"
	"github.com/okinjp/fedimtx-bridge/internal/budget"
	"github.com/okinjp/fedimtx-bridge/internal/config"
	"github.com/okinjp/fedimtx-bridge/internal/gate"
	"github.com/okinjp/fedimtx-bridge/internal/identity"
	"github.com/okinjp/fedimtx-bridge/internal/keys"
	"github.com/okinjp/fedimtx-bridge/internal/liveness"
	"github.com/okinjp/fedimtx-bridge/internal/matrixadmin"
	"github.com/okinjp/fedimtx-bridge/internal/netguard"
	"github.com/okinjp/fedimtx-bridge/internal/oidc"
	"github.com/okinjp/fedimtx-bridge/internal/resolve"
	"github.com/okinjp/fedimtx-bridge/internal/seal"
	"github.com/okinjp/fedimtx-bridge/internal/store"
	"github.com/okinjp/fedimtx-bridge/internal/upstream/mastodon"
	"github.com/okinjp/fedimtx-bridge/internal/upstream/misskey"
	"github.com/okinjp/fedimtx-bridge/internal/upstream/uphttp"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:], false)
	case "check":
		err = serve(os.Args[2:], true)
	case "whois", "held", "set-matrix-user", "unlock", "revoke-sessions":
		err = admin(os.Args[1], os.Args[2:])
	case "associate":
		err = associateCmd(os.Args[2:])
	case "oauth-delete", "unassociate":
		err = oauthDeleteCmd(os.Args[2:])
	case "keygen":
		err = writeNew(os.Args[2:], "keygen", keys.Generate)
	case "secretgen":
		err = writeNew(os.Args[2:], "secretgen", func() ([]byte, error) {
			b := make([]byte, 32)
			if _, err := rand.Read(b); err != nil {
				return nil, err
			}
			return []byte(base64.StdEncoding.EncodeToString(b) + "\n"), nil
		})
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fedimtx-bridge:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: fedimtx-bridge serve|check|keygen|secretgen|whois|associate|oauth-delete|held|set-matrix-user|unlock|revoke-sessions [flags]")
	os.Exit(2)
}

// buildMatrix makes the downstream admin client when configured. The
// token is read from its file and never logged.
func buildMatrix(cfg *config.Config) (*matrixadmin.Client, error) {
	if cfg.Matrix.BaseURL == "" && cfg.Matrix.AdminTokenFile == "" {
		return nil, nil
	}
	if cfg.Matrix.BaseURL == "" || cfg.Matrix.AdminTokenFile == "" {
		return nil, errors.New("matrix.base_url and matrix.admin_token_file must be set together")
	}
	b, err := os.ReadFile(cfg.Matrix.AdminTokenFile)
	if err != nil {
		return nil, err
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return nil, errors.New("matrix admin token file is empty")
	}
	if strings.HasPrefix(cfg.Matrix.BaseURL, "http://") {
		slog.Warn("matrix.base_url is http: the admin token travels unencrypted; only for a closed network")
	}
	return &matrixadmin.Client{BaseURL: cfg.Matrix.BaseURL, HostHeader: cfg.Matrix.HostHeader, Token: token, AdminRoomID: cfg.Matrix.AdminRoomID, ServerName: cfg.Matrix.ServerName}, nil
}

// protectList is who on_dead never touches: the admin token's own user
// plus the configured list (spec 9).
func protectList(cfg *config.Config) []string {
	out := append([]string{}, cfg.Matrix.Protect...)
	if cfg.Matrix.AdminUserID != "" {
		out = append(out, cfg.Matrix.AdminUserID)
	}
	return out
}

// writeNew writes a fresh secret to -out, refusing to overwrite.
func writeNew(args []string, name string, gen func() ([]byte, error)) error {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	out := fs.String("out", "", "file to create (mode 0600)")
	fs.Parse(args)
	if *out == "" {
		return errors.New(name + ": -out is required")
	}
	b, err := gen()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func serve(args []string, checkOnly bool) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	path := fs.String("config", "/etc/fedimtx-bridge/config.toml", "configuration file")
	fs.Parse(args)

	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	srcs := make([]keys.Source, len(cfg.Keys.Signing))
	for i, k := range cfg.Keys.Signing {
		srcs[i] = keys.Source{File: k.File, Created: k.Created}
	}
	ks, err := keys.Load(srcs)
	if err != nil {
		return err
	}
	sym := map[string][]byte{}
	for _, f := range []string{cfg.Keys.CookieKeyFile, cfg.Keys.CodeKeyFile, cfg.Keys.SubKeyFile} {
		k, err := config.ReadSymmetricKey(f)
		if err != nil {
			return err
		}
		sym[f] = k
	}
	var upstreamKey []byte
	if cfg.Server.Mode != config.ModeStateless {
		k, err := config.ReadSymmetricKey(cfg.Keys.UpstreamKeyFile)
		if err != nil {
			return err
		}
		upstreamKey = k
	}
	if cfg.Server.Mode == config.ModePostgres {
		if _, err := os.ReadFile(cfg.Database.DSNFile); err != nil {
			return err
		}
	}
	// Built even when on_dead is all none, so a lock the bridge set
	// under an earlier setting can still be taken off (spec 9).
	matrixClient, err := buildMatrix(cfg)
	if err != nil {
		return err
	}
	if cfg.OnDead.Any() {
		slog.Info("on_dead enabled", "suspended", cfg.OnDead.Suspended,
			"deleted", cfg.OnDead.Deleted, "host_gone", cfg.OnDead.HostGone)
	}
	clients := map[string]*oidc.Client{}
	for _, cl := range cfg.Clients {
		b, err := os.ReadFile(cl.SecretFile)
		if err != nil {
			return err
		}
		sec := strings.TrimSpace(string(b))
		if len(sec) < 32 {
			return fmt.Errorf("client %s: secret must be at least 32 characters (secretgen makes one)", cl.ID)
		}
		clients[cl.ID] = &oidc.Client{ID: cl.ID, Secret: []byte(sec), RedirectURIs: cl.RedirectURIs}
	}
	now := time.Now()
	if _, err := ks.Active(now); err != nil {
		return err
	}
	if ks.Due(now) {
		slog.Warn("signing key is older than 90 days; add a new key", "keygen", "fedimtx-bridge keygen")
	}
	if checkOnly {
		fmt.Println("config ok")
		return nil
	}

	flowSealer, err := seal.New(sym[cfg.Keys.CookieKeyFile])
	if err != nil {
		return err
	}
	codeSealer, err := seal.New(sym[cfg.Keys.CodeKeyFile])
	if err != nil {
		return err
	}
	lp := cfg.Localpart
	recommended := make([]oidc.Recommended, len(cfg.Server.Recommended))
	for i, r := range cfg.Server.Recommended {
		recommended[i] = oidc.Recommended{Host: r.Host, Name: r.Name}
	}
	p := &oidc.Provider{
		Issuer:           cfg.Server.Issuer,
		OperatorURL:      cfg.Server.OperatorURL,
		Recommended:      recommended,
		MatrixServerName: cfg.Matrix.ServerName,
		Keys:             ks,
		Clients:          clients,
		Flow:             flowSealer,
		Code:             codeSealer,
		SubKey:           sym[cfg.Keys.SubKeyFile],
		Localpart: func(id identity.Identity) string {
			return identity.Localpart(lp.For(id.Host), id.Username, id.Host)
		},
		Claims:    identity.Options{Birthdate: cfg.Claims.Birthdate, Locale: cfg.Claims.Locale},
		Stateless: cfg.Server.Mode == config.ModeStateless,
		Session:   cfg.Server.Mode != config.ModeStateless,
		// Step-up windows (spec 5). Config validation has filled the
		// defaults and bounds, so these are always positive here.
		LinkFresh:        time.Duration(*cfg.Session.LinkFreshMinutes) * time.Minute,
		DestructiveFresh: time.Duration(*cfg.Session.DestructiveFreshMinutes) * time.Minute,
	}
	gc := gate.Config{
		Allowlist:     cfg.Servers.Mode == "allowlist",
		Allow:         cfg.Servers.Allow,
		Deny:          cfg.Servers.Deny,
		RejectBots:    *cfg.Gates.RejectBots,
		MinAgeDays:    *cfg.Gates.MinAccountAgeDays,
		PerHostPerDay: *cfg.Gates.PerHostPerDay,
		GlobalPerHour: *cfg.Gates.GlobalPerHour,
	}
	if cfg.Server.Mode == config.ModeStateless {
		if gc.PerHostPerDay > 0 || gc.GlobalPerHour > 0 {
			slog.Info("stateless mode: creation rate limits are not applied")
		}
		gc.PerHostPerDay, gc.GlobalPerHour = 0, 0
	}
	g := gate.New(gc)
	// One upstream budget for the whole login path (spec 6): the
	// resolver (WebFinger and probe cache misses), Mastodon app
	// registration and the callback's upstream confirmation share it.
	// Cached work takes no slot. Per node, like the caches.
	upstreamBudget := budget.New(*cfg.Upstream.MaxConcurrent, *cfg.Upstream.MaxConcurrentPerHost)
	p.Budget = upstreamBudget
	rs := resolve.New(uphttp.UserAgent, g.HostAllowed, cfg.Servers.AllowPrivateHosts)
	rs.Budget = upstreamBudget
	rs.WebFingerTTL = time.Duration(*cfg.Upstream.WebFingerCacheMinutes) * time.Minute
	p.Resolver = rs
	// Stateless cannot tell a new person from a returning one: it applies
	// the server policy, bots and account age, not the creation rate limits
	// or automatic holds (spec 6, 2026-12-11).
	p.Gate = func(ctx context.Context, id identity.Identity, sub string) error {
		return g.Check(ctx, id, sub, true)
	}
	// DB modes: open the store (migrating), and let the account service
	// run logins (gates, holds, token storage). The liveness loop starts
	// below once the upstream clients exist.
	var st *store.Store
	if cfg.Server.Mode != config.ModeStateless {
		var err error
		switch cfg.Server.Mode {
		case config.ModeSQLite:
			st, err = store.OpenSQLite(context.Background(), cfg.Database.Path, upstreamKey)
		case config.ModePostgres:
			b, rerr := os.ReadFile(cfg.Database.DSNFile)
			if rerr != nil {
				return rerr
			}
			st, err = store.OpenPostgres(context.Background(), strings.TrimSpace(string(b)), upstreamKey)
		}
		if err != nil {
			return err
		}
		defer st.Close()
	}
	if len(cfg.Servers.AllowPrivateHosts) > 0 {
		slog.Warn("servers.allow_private_hosts is set: the SSRF guard is off for these hosts", "hosts", cfg.Servers.AllowPrivateHosts)
	}
	hc := netguard.Client(netguard.Options{PrivateHosts: cfg.Servers.AllowPrivateHosts}, nil)
	clientID := cfg.Server.Issuer + "/client"
	var appStore mastodon.AppStore = &mastodon.MemoryAppStore{}
	if st != nil {
		appStore = dbAppStore{st}
	}
	p.Upstreams = map[string]oidc.Upstream{
		"miauth":         &misskey.MiAuth{HTTP: hc, AppName: cfg.Server.Name},
		"misskey-oauth2": &misskey.OAuth2{HTTP: hc, ClientID: clientID},
		"mastodon":       &mastodon.Mastodon{HTTP: hc, Apps: appStore, AppName: cfg.Server.Name, Website: cfg.Server.Issuer, Budget: upstreamBudget},
	}
	var svc *account.Service
	if st != nil {
		svc = &account.Service{
			Store: st, Gate: g, SubKey: sym[cfg.Keys.SubKeyFile],
			Localpart: p.Localpart,
			// Unlink cooldown (spec 6); 0 disables it.
			UnlinkCooldown: time.Duration(*cfg.Gates.UnlinkCooldownDays) * 24 * time.Hour,
			Revoke: func(ctx context.Context, t oidc.Target, token string) error {
				up, ok := p.Upstreams[t.Method]
				if !ok {
					return fmt.Errorf("unknown method %q", t.Method)
				}
				return up.Revoke(ctx, t, token)
			},
			OnDead: account.OnDeadPolicy{
				Suspended: cfg.OnDead.Suspended,
				Deleted:   cfg.OnDead.Deleted,
				HostGone:  cfg.OnDead.HostGone,
			},
			MatrixServerName: cfg.Matrix.ServerName,
			MatrixProtect:    protectList(cfg),
		}
		if matrixClient != nil {
			svc.Matrix = matrixClient
		}
		p.Auth, p.Accounts = svc, svc
		if cfg.MatrixSelfLink() && matrixClient != nil {
			// Existing-Matrix-account self-link (spec 11): the
			// choice appears at the register confirmation only
			// when every piece it needs is configured.
			p.MatrixLink = matrixClient
		}
	}
	p.Canonical = (&resolve.Canonical{HTTP: hc, Prober: rs.Prober, Lookup: rs.LookupAccountHostUnderBudget}).Host
	mux := http.NewServeMux()
	p.Register(mux)
	mux.Handle("GET /client", misskey.ClientPage(clientID, cfg.Server.Issuer+"/callback/misskey-oauth2", cfg.Server.Name))
	srv := &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if svc != nil {
		checker := &liveness.Checker{
			Store: st, HTTP: hc,
			GracePeriod: time.Duration(*cfg.Liveness.GraceDays) * 24 * time.Hour,
			HostDelay:   time.Second,
			Recompute:   svc.RecomputeState,
			Reconcile:   svc.ReconcileAll,
		}
		go checker.Run(ctx)
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	slog.Info("listening", "addr", cfg.Server.Listen, "issuer", cfg.Server.Issuer, "mode", cfg.Server.Mode)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// dbAppStore caches Mastodon app registrations in the database (spec 12),
// so several nodes share one registration per host.
type dbAppStore struct{ st *store.Store }

func (d dbAppStore) Get(ctx context.Context, host string) (*mastodon.App, error) {
	a, err := d.st.GetMastodonApp(ctx, host)
	if err != nil || a == nil {
		return nil, err
	}
	return &mastodon.App{ClientID: a.ClientID, ClientSecret: a.ClientSecret, Scope: a.Scope}, nil
}

func (d dbAppStore) Put(ctx context.Context, host string, a *mastodon.App) error {
	return d.st.PutMastodonApp(ctx, store.MastodonApp{
		Host: host, ClientID: a.ClientID, ClientSecret: a.ClientSecret, Scope: a.Scope,
	})
}

func (d dbAppStore) Delete(ctx context.Context, host string) error {
	return d.st.DeleteMastodonApp(ctx, host)
}
