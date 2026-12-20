// Package config loads and validates the bridge's TOML configuration file.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Mode is where the bridge keeps state.
type Mode string

const (
	ModeStateless Mode = "stateless"
	ModeSQLite    Mode = "sqlite"
	ModePostgres  Mode = "postgres"
)

// Config is the whole configuration file. Every node gets the same file.
type Config struct {
	Server    Server    `toml:"server"`
	Keys      Keys      `toml:"keys"`
	Clients   []Client  `toml:"clients"`
	Claims    Claims    `toml:"claims"`
	Servers   Servers   `toml:"servers"`
	Gates     Gates     `toml:"gates"`
	Localpart Localpart `toml:"localpart"`
	Database  Database  `toml:"database"`
	Upstream  Upstream  `toml:"upstream"`
	Liveness  Liveness  `toml:"liveness"`
	Session   Session   `toml:"session"`
	OnDead    OnDead    `toml:"on_dead"`
	Matrix    Matrix    `toml:"matrix"`
}

// OnDead is what happens on the Matrix side when every upstream account
// of a person is dead (spec 9), per death reason. Each value is "none"
// (default: existing Matrix sessions are not touched), "lock" or
// "logout". There is deliberately no deactivate: it cannot be undone.
// DB modes only; stateless cannot tell that someone died.
type OnDead struct {
	Suspended string `toml:"suspended"`
	Deleted   string `toml:"deleted"` // memorial counts here too
	HostGone  string `toml:"host_gone"`
}

// Action returns the configured action for a death reason.
func (o OnDead) Action(reason string) string {
	var a string
	switch reason {
	case "suspended":
		a = o.Suspended
	case "deleted", "memorial":
		a = o.Deleted
	case "host_gone":
		a = o.HostGone
	}
	if a == "" {
		return "none"
	}
	return a
}

// Any says whether any reason does more than none.
func (o OnDead) Any() bool {
	return o.Action("suspended") != "none" ||
		o.Action("deleted") != "none" ||
		o.Action("host_gone") != "none"
}

// Matrix is the downstream homeserver the on_dead actions and the admin
// CLI talk about (spec 9, 11). The admin token belongs to a server-admin
// user; it is read from a file so it is not in the shared config.
type Matrix struct {
	// BaseURL is where the homeserver's client/admin API answers, such
	// as "https://example.org". http is accepted for a closed lab
	// network; the admin token travels on it, so prefer https.
	BaseURL string `toml:"base_url"`
	// HostHeader, when set, is sent as the HTTP Host header instead
	// of the BaseURL host. It is for a BaseURL that reaches a
	// reverse proxy by loopback address or IP while the proxy
	// routes by virtual host (for example base_url
	// "http://127.0.0.1:8080" with host_header "matrix.example.org"
	// for an nginx receiver shared by several names). TLS
	// verification still uses the BaseURL host, so this is meant
	// for plain-http loopback hops, not for renaming an https
	// endpoint. When empty and BaseURL's host is an IP address or
	// localhost, it defaults to ServerName (see validation); a
	// DNS-named BaseURL keeps its own host.
	HostHeader string `toml:"host_header"`
	// ServerName is the Matrix server name in user IDs
	// (@localpart:server_name). It can differ from the BaseURL host.
	ServerName string `toml:"server_name"`
	// AdminTokenFile holds a server-admin user's access token.
	AdminTokenFile string `toml:"admin_token_file"`
	// AdminUserID is that admin user. It is never locked or logged out,
	// and neither is anyone in Protect (spec 9: server admins are not
	// locked). The homeserver also refuses, this is the first line.
	AdminUserID string   `toml:"admin_user_id"`
	Protect     []string `toml:"protect"`
	// AdminRoomID is the Tuwunel admin room (!roomid:server) the bridge
	// sends associate commands to when a person links an existing
	// Matrix account themselves (spec 11). The admin token's user must
	// be a server admin joined to that room. With BaseURL, ServerName
	// and AdminTokenFile it turns the Matrix-password choice on at the
	// register confirmation; without any of them that choice is not
	// shown and linking an existing account stays an admin task.
	AdminRoomID string `toml:"admin_room_id"`
}

// Database says where DB-mode state lives (spec 2, 12).
type Database struct {
	// Path is the sqlite file (mode = "sqlite").
	Path string `toml:"path"`
	// DSNFile holds the postgres connection string (mode = "postgres").
	// A file, not a config value, so the password is not in the config
	// that is copied to every node.
	DSNFile string `toml:"dsn_file"`
}

// Upstream caps the work the unauthenticated login endpoints can send
// upstream at once (spec 6). One login request can become several
// upstream requests (WebFinger, a host probe, an app registration, the
// callback's token exchange), so concurrency towards upstream has a
// ceiling overall and per host. Work served from cache takes no slot.
// The limits are per node: with several nodes the effective ceiling is
// the configured value times the node count.
type Upstream struct {
	// MaxConcurrent is how many upstream operations may run at once in
	// total. Default 32; 0 is unlimited (not recommended).
	MaxConcurrent *int `toml:"max_concurrent"`
	// MaxConcurrentPerHost is the same per upstream host, so one host
	// cannot take the whole budget. Default 8; 0 is unlimited.
	MaxConcurrentPerHost *int `toml:"max_concurrent_per_host"`
	// WebFingerCacheMinutes is how long an acct-to-host answer (and a
	// "not known" answer) is kept in node memory. Default 5. It is a
	// personal account's mapping, so it stays short: at most 60.
	WebFingerCacheMinutes *int `toml:"webfinger_cache_minutes"`
}

// Liveness tunes the periodic upstream check (spec 8). DB modes only.
type Liveness struct {
	// GraceDays is how long a host may stay unreachable before its
	// accounts count as dead (host_gone). Default 30.
	GraceDays *int `toml:"grace_days"`
}

// Session tunes the step-up re-authentication for account management
// (spec 5). DB modes only: stateless has no bridge session. The windows
// are how fresh the person's own last upstream authentication must be;
// linking another account gets the longer window, unlinking and
// withdrawal the shorter one. Liveness checks never count: they prove
// the account exists, not that the person is present.
type Session struct {
	// LinkFreshMinutes is the freshness window for starting to link
	// another account. Default 60.
	LinkFreshMinutes *int `toml:"link_fresh_minutes"`
	// DestructiveFreshMinutes is the freshness window for unlinking an
	// account and for withdrawal. Default 15.
	DestructiveFreshMinutes *int `toml:"destructive_fresh_minutes"`
}

// Servers is which upstream servers may be used (spec 6).
type Servers struct {
	Mode  string   `toml:"mode"`  // "open" (default) or "allowlist"
	Allow []string `toml:"allow"` // host or "*.suffix"
	Deny  []string `toml:"deny"`  // always applied
	// AllowPrivateHosts are exact host names that may resolve to non-public
	// addresses (spec 7). For a lab on a private network. This turns the
	// SSRF guard off for those hosts only; every other host is still
	// refused when it resolves privately. Empty (the default) refuses all.
	AllowPrivateHosts []string `toml:"allow_private_hosts"`
}

// Gates are the abuse gates for new people (spec 6). Unset keeps the
// default; 0 or false turns one off. The creation gates apply once,
// when a person is created; linking another account to an existing
// person is not gated on bot flag, account age or creation rate. The
// one exception is UnlinkCooldownDays, which also covers linking an
// unlinked account to a different person.
type Gates struct {
	RejectBots        *bool `toml:"reject_bots"`          // default true
	MinAccountAgeDays *int  `toml:"min_account_age_days"` // default 7
	PerHostPerDay     *int  `toml:"per_host_per_day"`     // default 3
	GlobalPerHour     *int  `toml:"global_per_hour"`      // default 30
	// UnlinkCooldownDays is how long an unlinked upstream account may
	// not create a new person or link to a different person. Re-linking
	// to the same person is exempt, and withdrawal sets no cooldown.
	// Default 7; 0 disables it (and no tombstone is kept).
	UnlinkCooldownDays *int `toml:"unlink_cooldown_days"`
}

func setDefault[T any](p **T, v T) {
	if *p == nil {
		*p = &v
	}
}

// Claims turns on the claims that are off by default (spec 10).
type Claims struct {
	Birthdate bool `toml:"birthdate"`
	Locale    bool `toml:"locale"`
}

// Localpart decides the Matrix localpart sent as the username claim (spec 11).
// Changing it only affects accounts created afterwards.
type Localpart struct {
	// Template is used for every host not in Hosts. Default "{user}={host}".
	Template string `toml:"template"`
	// Hosts maps a canonical host to its own template.
	Hosts map[string]string `toml:"hosts"`
}

// For returns the template for host.
func (l Localpart) For(host string) string {
	if t, ok := l.Hosts[host]; ok {
		return t
	}
	return l.Template
}

type Server struct {
	// Listen is the address the HTTP server binds, such as "127.0.0.1:8080".
	Listen string `toml:"listen"`
	// Issuer is the public base URL; it is the OIDC iss and must not change.
	Issuer string `toml:"issuer"`
	Mode   Mode   `toml:"mode"`
	// Name is shown to users on upstream consent pages. Default: issuer host.
	Name string `toml:"name"`
	// OperatorURL, when set, is linked as 運用者情報 in the footer of
	// every browser page. Optional; empty shows no link.
	OperatorURL string `toml:"operator_url"`
	// Recommended lists upstream servers offered as one-tap shortcuts
	// on the login page (spec 10). Display only: it neither allows nor
	// denies anything, and an empty list shows nothing.
	Recommended []RecommendedHost `toml:"recommended"`
}

// RecommendedHost is one login-page shortcut: a plain upstream host,
// with an optional display name shown next to it.
type RecommendedHost struct {
	Host string `toml:"host"`
	Name string `toml:"name"`
}

// Keys points at key files kept outside the database (spec 12).
type Keys struct {
	// Signing lists RS256 keys, oldest first or in any order.
	Signing []SigningKey `toml:"signing"`
	// Each of these is a file holding 32 random bytes, base64 encoded.
	CookieKeyFile   string `toml:"cookie_key_file"`
	CodeKeyFile     string `toml:"code_key_file"`
	SubKeyFile      string `toml:"sub_key_file"`
	UpstreamKeyFile string `toml:"upstream_key_file"` // DB modes only
}

type SigningKey struct {
	File    string    `toml:"file"`
	Created time.Time `toml:"created"`
}

// Client is a statically registered downstream relying party.
type Client struct {
	ID           string   `toml:"id"`
	SecretFile   string   `toml:"secret_file"`
	RedirectURIs []string `toml:"redirect_uris"`
}

// Load reads and validates the file at path.
func Load(path string) (*Config, error) {
	var c Config
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, len(und))
		for i, k := range und {
			keys[i] = k.String()
		}
		return nil, fmt.Errorf("config: unknown keys: %s", strings.Join(keys, ", "))
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Validate checks values that do not need the key files to be read.
func (c *Config) Validate() error {
	var errs []error
	if c.Server.Listen == "" {
		c.Server.Listen = "127.0.0.1:8080"
	}
	switch c.Server.Mode {
	case "":
		c.Server.Mode = ModeStateless
	case ModeStateless, ModeSQLite, ModePostgres:
	default:
		errs = append(errs, fmt.Errorf("server.mode: unknown mode %q", c.Server.Mode))
	}
	if c.Server.OperatorURL != "" {
		if err := checkOperatorURL(c.Server.OperatorURL); err != nil {
			errs = append(errs, err)
		}
	}
	seenRecommended := map[string]bool{}
	for i := range c.Server.Recommended {
		r := &c.Server.Recommended[i]
		r.Host = strings.ToLower(strings.TrimSpace(r.Host))
		r.Name = strings.TrimSpace(r.Name)
		if err := checkRecommendedHost(r.Host); err != nil {
			errs = append(errs, fmt.Errorf("server.recommended[%d]: %w", i, err))
			continue
		}
		if seenRecommended[r.Host] {
			errs = append(errs, fmt.Errorf("server.recommended[%d]: duplicate host %q", i, r.Host))
		}
		seenRecommended[r.Host] = true
		if len([]rune(r.Name)) > 64 || strings.ContainsAny(r.Name, "\r\n") {
			errs = append(errs, fmt.Errorf("server.recommended[%d]: name must be at most 64 characters on one line", i))
		}
	}
	if err := checkIssuer(c.Server.Issuer); err != nil {
		errs = append(errs, err)
	} else if c.Server.Name == "" {
		u, _ := url.Parse(c.Server.Issuer)
		c.Server.Name = u.Host
	}
	if len(c.Keys.Signing) == 0 {
		errs = append(errs, errors.New("keys.signing: at least one key is required"))
	}
	for i, k := range c.Keys.Signing {
		if k.File == "" || k.Created.IsZero() {
			errs = append(errs, fmt.Errorf("keys.signing[%d]: file and created are required", i))
		}
	}
	for name, f := range map[string]string{
		"cookie_key_file": c.Keys.CookieKeyFile,
		"code_key_file":   c.Keys.CodeKeyFile,
		"sub_key_file":    c.Keys.SubKeyFile,
	} {
		if f == "" {
			errs = append(errs, fmt.Errorf("keys.%s is required", name))
		}
	}
	if c.Server.Mode != ModeStateless && c.Keys.UpstreamKeyFile == "" {
		errs = append(errs, errors.New("keys.upstream_key_file is required outside stateless mode"))
	}
	switch c.Server.Mode {
	case ModeSQLite:
		if c.Database.Path == "" {
			errs = append(errs, errors.New("database.path is required in sqlite mode"))
		}
	case ModePostgres:
		if c.Database.DSNFile == "" {
			errs = append(errs, errors.New("database.dsn_file is required in postgres mode"))
		}
	}
	setDefault(&c.Upstream.MaxConcurrent, 32)
	setDefault(&c.Upstream.MaxConcurrentPerHost, 8)
	setDefault(&c.Upstream.WebFingerCacheMinutes, 5)
	for name, v := range map[string]int{
		"max_concurrent":          *c.Upstream.MaxConcurrent,
		"max_concurrent_per_host": *c.Upstream.MaxConcurrentPerHost,
	} {
		if v < 0 || v > 10000 {
			errs = append(errs, fmt.Errorf("upstream.%s must be between 0 and 10000", name))
		}
	}
	if *c.Upstream.MaxConcurrent > 0 &&
		*c.Upstream.MaxConcurrentPerHost > *c.Upstream.MaxConcurrent {
		errs = append(errs, errors.New("upstream.max_concurrent_per_host must not exceed upstream.max_concurrent"))
	}
	if *c.Upstream.WebFingerCacheMinutes < 1 || *c.Upstream.WebFingerCacheMinutes > 60 {
		errs = append(errs, errors.New("upstream.webfinger_cache_minutes must be between 1 and 60"))
	}
	setDefault(&c.Liveness.GraceDays, 30)
	if *c.Liveness.GraceDays < 0 {
		errs = append(errs, errors.New("liveness.grace_days must not be negative"))
	}
	setDefault(&c.Session.LinkFreshMinutes, 60)
	setDefault(&c.Session.DestructiveFreshMinutes, 15)
	for name, v := range map[string]int{
		"link_fresh_minutes":        *c.Session.LinkFreshMinutes,
		"destructive_fresh_minutes": *c.Session.DestructiveFreshMinutes,
	} {
		// At least a minute: re-authentication is followed by repeating
		// the operation, so a zero window could never be satisfied.
		// At most the session's own 30 days.
		if v < 1 || v > 30*24*60 {
			errs = append(errs, fmt.Errorf("session.%s must be between 1 and %d", name, 30*24*60))
		}
	}
	errs = append(errs, c.validateOnDead()...)
	switch c.Servers.Mode {
	case "":
		c.Servers.Mode = "open"
	case "open", "allowlist":
	default:
		errs = append(errs, fmt.Errorf("servers.mode: %q is not open or allowlist", c.Servers.Mode))
	}
	if c.Servers.Mode == "allowlist" && len(c.Servers.Allow) == 0 {
		errs = append(errs, errors.New("servers.allow: allowlist mode needs at least one host"))
	}
	for i, h := range c.Servers.AllowPrivateHosts {
		n, err := checkPrivateHost(h)
		if err != nil {
			errs = append(errs, err)
		}
		c.Servers.AllowPrivateHosts[i] = n
	}
	setDefault(&c.Gates.RejectBots, true)
	setDefault(&c.Gates.MinAccountAgeDays, 7)
	setDefault(&c.Gates.PerHostPerDay, 3)
	setDefault(&c.Gates.GlobalPerHour, 30)
	setDefault(&c.Gates.UnlinkCooldownDays, 7)
	for name, v := range map[string]int{
		"min_account_age_days": *c.Gates.MinAccountAgeDays,
		"per_host_per_day":     *c.Gates.PerHostPerDay,
		"global_per_hour":      *c.Gates.GlobalPerHour,
	} {
		if v < 0 {
			errs = append(errs, fmt.Errorf("gates.%s must not be negative", name))
		}
	}
	if *c.Gates.UnlinkCooldownDays < 0 || *c.Gates.UnlinkCooldownDays > 3650 {
		errs = append(errs, errors.New("gates.unlink_cooldown_days must be between 0 and 3650"))
	}
	if c.Localpart.Template == "" {
		c.Localpart.Template = "{user}={host}"
	}
	errs = append(errs, c.Localpart.validate()...)
	seen := map[string]bool{}
	for i, cl := range c.Clients {
		switch {
		case cl.ID == "":
			errs = append(errs, fmt.Errorf("clients[%d]: id is required", i))
		case seen[cl.ID]:
			errs = append(errs, fmt.Errorf("clients[%d]: duplicate id %q", i, cl.ID))
		}
		seen[cl.ID] = true
		if cl.SecretFile == "" {
			errs = append(errs, fmt.Errorf("clients[%d]: secret_file is required", i))
		}
		if len(cl.RedirectURIs) == 0 {
			errs = append(errs, fmt.Errorf("clients[%d]: at least one redirect_uri is required", i))
		}
		for _, r := range cl.RedirectURIs {
			if err := checkRedirect(r); err != nil {
				errs = append(errs, fmt.Errorf("clients[%d]: %w", i, err))
			}
		}
	}
	return errors.Join(errs...)
}

// validateOnDead checks the [on_dead] and [matrix] sections (spec 9).
func (c *Config) validateOnDead() []error {
	var errs []error
	for name, v := range map[string]*string{
		"suspended": &c.OnDead.Suspended,
		"deleted":   &c.OnDead.Deleted,
		"host_gone": &c.OnDead.HostGone,
	} {
		*v = strings.ToLower(strings.TrimSpace(*v))
		switch *v {
		case "":
			*v = "none"
		case "none", "lock", "logout":
		default:
			errs = append(errs, fmt.Errorf("on_dead.%s: %q is not none, lock or logout (deactivate is not offered: it cannot be undone)", name, *v))
		}
	}
	m := &c.Matrix
	m.BaseURL = strings.TrimSuffix(strings.TrimSpace(m.BaseURL), "/")
	if m.BaseURL != "" {
		u, err := url.Parse(m.BaseURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
			u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			errs = append(errs, fmt.Errorf("matrix.base_url: must be an http(s) URL without user, query or fragment: %q", m.BaseURL))
		}
	}
	m.HostHeader = strings.ToLower(strings.TrimSpace(m.HostHeader))
	if m.HostHeader != "" {
		if m.BaseURL == "" {
			errs = append(errs, errors.New("matrix.host_header requires matrix.base_url"))
		}
		if !validHostHeader(m.HostHeader) {
			errs = append(errs, fmt.Errorf("matrix.host_header: %q is not a host[:port]", m.HostHeader))
		}
	}
	m.ServerName = strings.ToLower(strings.TrimSpace(m.ServerName))
	if m.ServerName != "" && strings.ContainsAny(m.ServerName, "@ \t/") {
		errs = append(errs, fmt.Errorf("matrix.server_name: %q is not a server name", m.ServerName))
	}
	// Default the Host header to the server name when base_url
	// reaches the proxy by IP address or localhost: that address
	// cannot be the virtual host name the proxy routes by, and
	// the server name usually is. A base_url with a DNS name is
	// left alone, since that name is presumably the virtual host
	// already and may differ from the server name (delegation).
	// An explicit host_header always wins; to send the base_url
	// host anyway, set host_header to that host explicitly.
	if m.HostHeader == "" && m.ServerName != "" && m.BaseURL != "" {
		if u, err := url.Parse(m.BaseURL); err == nil {
			if h := u.Hostname(); h == "localhost" {
				m.HostHeader = m.ServerName
			} else if _, err := netip.ParseAddr(h); err == nil {
				m.HostHeader = m.ServerName
			}
		}
	}
	if m.AdminUserID != "" && !ValidMatrixUserID(m.AdminUserID) {
		errs = append(errs, fmt.Errorf("matrix.admin_user_id: %q is not a Matrix user ID (@localpart:server)", m.AdminUserID))
	}
	for _, id := range m.Protect {
		if !ValidMatrixUserID(id) {
			errs = append(errs, fmt.Errorf("matrix.protect: %q is not a Matrix user ID (@localpart:server)", id))
		}
	}
	m.AdminRoomID = strings.TrimSpace(m.AdminRoomID)
	if m.AdminRoomID != "" && !ValidMatrixRoomID(m.AdminRoomID) {
		errs = append(errs, fmt.Errorf("matrix.admin_room_id: %q is not a Matrix room ID (!id:server)", m.AdminRoomID))
	}
	if m.AdminRoomID != "" && c.Server.Mode == ModeStateless {
		errs = append(errs, errors.New("matrix.admin_room_id: linking an existing Matrix account needs a DB mode (sqlite or postgres)"))
	}
	if c.OnDead.Any() {
		if c.Server.Mode == ModeStateless {
			errs = append(errs, errors.New("on_dead: lock/logout need a DB mode (sqlite or postgres); stateless cannot tell that someone died"))
		}
		if m.BaseURL == "" {
			errs = append(errs, errors.New("matrix.base_url is required when on_dead is lock or logout"))
		}
		if m.ServerName == "" {
			errs = append(errs, errors.New("matrix.server_name is required when on_dead is lock or logout"))
		}
		if m.AdminTokenFile == "" {
			errs = append(errs, errors.New("matrix.admin_token_file is required when on_dead is lock or logout"))
		}
	}
	return errs
}

// validHostHeader checks the host[:port] shape of a Host header
// value: no scheme, user, path, query or spaces. A bracketed IPv6
// literal with a port is accepted.
func validHostHeader(s string) bool {
	if strings.ContainsAny(s, " \t/@?#\\") {
		return false
	}
	u, err := url.Parse("//" + s)
	return err == nil && u.Host == s && u.Hostname() != ""
}

// ValidMatrixUserID checks the @localpart:server shape. The localpart
// alphabet is the one identity.Localpart produces, plus what existing
// accounts may already have.
func ValidMatrixUserID(id string) bool {
	local, server, ok := strings.Cut(strings.TrimPrefix(id, "@"), ":")
	if !ok || !strings.HasPrefix(id, "@") || local == "" || server == "" {
		return false
	}
	if strings.ContainsAny(id, " \t") {
		return false
	}
	for _, r := range local {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._=-/+", r)) {
			return false
		}
	}
	return !strings.ContainsAny(server, "/@")
}

// ValidMatrixRoomID checks the !id:server shape of a room ID. An alias
// (#admins:server) is refused on purpose: sending to an alias needs a
// resolve step whose answer could point elsewhere, and the admin room
// is exactly where that must not happen.
func ValidMatrixRoomID(id string) bool {
	local, server, ok := strings.Cut(strings.TrimPrefix(id, "!"), ":")
	if !ok || !strings.HasPrefix(id, "!") || local == "" || server == "" {
		return false
	}
	if strings.ContainsAny(id, " \t/@") {
		return false
	}
	return true
}

// MatrixSelfLink says whether the existing-Matrix-account choice can
// be shown at the register confirmation (spec 11): the password proof
// needs the homeserver API, the associate command needs the admin
// token and room, and the account's server must be known to check the
// proven ID belongs here. All four, or the choice is not offered.
func (c *Config) MatrixSelfLink() bool {
	m := c.Matrix
	return c.Server.Mode != ModeStateless && m.BaseURL != "" &&
		m.ServerName != "" && m.AdminTokenFile != "" && m.AdminRoomID != ""
}

func checkIssuer(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("server.issuer: must be an https URL without query or fragment: %q", s)
	}
	if strings.HasSuffix(u.Path, "/") {
		return fmt.Errorf("server.issuer: must not end with a slash: %q", s)
	}
	return nil
}

// The operator page is linked from every browser page, so it must be a
// plain https URL: no credentials in the URL, no fragment.
func checkOperatorURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("server.operator_url: must be an https URL without userinfo or fragment: %q", s)
	}
	return nil
}

// A recommended host is typed by the user as a bare server name, so it
// must already be one: no scheme, path, account, port or spaces. (Ports
// are refused rather than parsed: upstream servers here are named
// hosts, and a port in a shortcut would be a config mistake.)
func checkRecommendedHost(s string) error {
	if s == "" || strings.ContainsAny(s, " \t\r\n/@:") || strings.Contains(s, "..") ||
		strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return fmt.Errorf("host must be a plain server name: %q", s)
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" {
			return fmt.Errorf("host must be a plain server name: %q", s)
		}
	}
	return nil
}

// Redirect URIs are matched exactly (spec 10), so they must be absolute https.
func checkRedirect(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Fragment != "" {
		return fmt.Errorf("redirect_uri must be an absolute https URL without fragment: %q", s)
	}
	return nil
}

// ReadSymmetricKey reads a base64 file holding exactly 32 bytes.
func ReadSymmetricKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := decodeKey(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// Two hosts must never map one username to the same localpart, so the
// default template needs {host} and only one host may go without it.
func (l Localpart) validate() []error {
	var errs []error
	check := func(name, t string) {
		if !strings.Contains(t, "{user}") {
			errs = append(errs, fmt.Errorf("%s: template must contain {user}: %q", name, t))
		}
		rest := strings.NewReplacer("{user}", "", "{host}", "").Replace(t)
		if strings.ContainsAny(rest, "{}") {
			errs = append(errs, fmt.Errorf("%s: only {user} and {host} are allowed: %q", name, t))
		}
	}
	check("localpart.template", l.Template)
	if !strings.Contains(l.Template, "{host}") {
		errs = append(errs, errors.New("localpart.template must contain {host}"))
	}
	var bare []string
	for h, t := range l.Hosts {
		check("localpart.hosts."+h, t)
		if h != strings.ToLower(h) {
			errs = append(errs, fmt.Errorf("localpart.hosts: host must be lower case: %q", h))
		}
		if !strings.Contains(t, "{host}") {
			bare = append(bare, h)
		}
	}
	if len(bare) > 1 {
		errs = append(errs, fmt.Errorf("localpart.hosts: only one host may use a template without {host}, got %v", bare))
	}
	return errs
}

// checkPrivateHost accepts one exact host name (or address literal) and
// returns it normalized. Wildcards, schemes, ports and paths are refused:
// the entry must name the one host whose private addresses are allowed, so
// a typo cannot widen it into a range.
func checkPrivateHost(h string) (string, error) {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if n == "" || strings.ContainsAny(n, "*:/@?#[] \t") {
		return n, fmt.Errorf("servers.allow_private_hosts: %q is not an exact host name", h)
	}
	if _, err := netip.ParseAddr(n); err == nil {
		return n, nil
	}
	for _, label := range strings.Split(n, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return n, fmt.Errorf("servers.allow_private_hosts: %q is not an exact host name", h)
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return n, fmt.Errorf("servers.allow_private_hosts: %q is not an exact host name (punycode for non-ASCII)", h)
			}
		}
	}
	return n, nil
}
