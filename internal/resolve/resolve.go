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

	"gitlab.com/okin-jp-group/fediprobe"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/netguard"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/oidc"
)

// Resolver implements oidc.Resolver.
type Resolver struct {
	Prober *fediprobe.Prober
	Probe  *fediprobe.Resolver
	Policy func(host string) error // the server policy; nil allows all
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
		h, err := r.Prober.LookupAccountHost(ctx, in.Username, in.Host)
		switch {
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
	s, err := r.Probe.Resolve(ctx, server)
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

// Invalidate tells fediprobe the record for host was wrong, so the next
// login probes again.
func (r *Resolver) Invalidate(ctx context.Context, host, reason string) {
	if err := r.Probe.Invalidate(ctx, host, reason); err != nil {
		slog.Warn("fediprobe invalidate", "host", host, "err", err)
	}
}
