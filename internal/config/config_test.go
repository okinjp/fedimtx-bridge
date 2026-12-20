package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func load(t *testing.T, body string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.toml")
	os.WriteFile(p, []byte(body), 0o600)
	return Load(p)
}

const base = `
[server]
issuer = "https://auth.example"
[keys]
cookie_key_file = "c"
code_key_file = "d"
sub_key_file = "s"
[[keys.signing]]
file = "k.pem"
created = 2027-01-01T00:00:00Z
[[clients]]
id = "fedi-bridge"
secret_file = "x"
redirect_uris = ["https://example.org/_tuwunel/sso/callback/fedi-bridge"]
`

func TestExampleLoads(t *testing.T) {
	c, err := Load("../../config.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.Mode != ModeStateless || len(c.Clients) != 1 {
		t.Fatalf("%+v", c)
	}
}

func TestDefaults(t *testing.T) {
	c, err := load(t, base)
	if err != nil {
		t.Fatal(err)
	}
	if !*c.Gates.RejectBots || *c.Gates.MinAccountAgeDays != 7 || *c.Gates.PerHostPerDay != 3 || *c.Gates.GlobalPerHour != 30 || c.Servers.Mode != "open" {
		t.Fatalf("gate defaults %+v", c.Gates)
	}
	if c.Server.Listen != "127.0.0.1:8080" || c.Server.Mode != ModeStateless {
		t.Fatalf("%+v", c.Server)
	}
}

func TestRecommendedHosts(t *testing.T) {
	body := strings.Replace(base, "[server]", "[server]\nrecommended = [{host = \"EL.Example.org\", name = \" エリすず \"}, {host = \"mi.example\"}]", 1)
	c, err := load(t, body)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Server.Recommended) != 2 ||
		c.Server.Recommended[0].Host != "el.example.org" || c.Server.Recommended[0].Name != "エリすず" ||
		c.Server.Recommended[1].Host != "mi.example" || c.Server.Recommended[1].Name != "" {
		t.Fatalf("recommended not normalised: %+v", c.Server.Recommended)
	}
}

func TestRejects(t *testing.T) {
	cases := map[string]string{
		"http issuer":         strings.Replace(base, "https://auth.example", "http://auth.example", 1),
		"trailing slash":      strings.Replace(base, "https://auth.example", "https://auth.example/", 1),
		"unknown key":         base + "\n[extra]\nfoo = 1\n",
		"recommended scheme":  strings.Replace(base, "[server]", "[server]\nrecommended = [{host = \"https://mi.example\"}]", 1),
		"recommended acct":    strings.Replace(base, "[server]", "[server]\nrecommended = [{host = \"@alice@mi.example\"}]", 1),
		"recommended port":    strings.Replace(base, "[server]", "[server]\nrecommended = [{host = \"mi.example:8443\"}]", 1),
		"recommended empty":   strings.Replace(base, "[server]", "[server]\nrecommended = [{name = \"x\"}]", 1),
		"recommended dup":     strings.Replace(base, "[server]", "[server]\nrecommended = [{host = \"mi.example\"}, {host = \"MI.example\"}]", 1),
		"recommended long nm": strings.Replace(base, "[server]", "[server]\nrecommended = [{host = \"mi.example\", name = \""+strings.Repeat("あ", 65)+"\"}]", 1),
		"http operator":       strings.Replace(base, "[server]", "[server]\noperator_url = \"http://example.invalid/\"", 1),
		"operator userinfo":   strings.Replace(base, "[server]", "[server]\noperator_url = \"https://user@example.invalid/\"", 1),
		"operator fragment":   strings.Replace(base, "[server]", "[server]\noperator_url = \"https://example.invalid/#x\"", 1),
		"db mode no key":      strings.Replace(base, "[keys]", "[keys]\n", 1) + "", // replaced below
		"http redirect":       strings.Replace(base, "https://example.org/", "http://example.org/", 1),
		"duplicate client":    base + "\n[[clients]]\nid = \"fedi-bridge\"\nsecret_file = \"y\"\nredirect_uris = [\"https://a.example/cb\"]\n",
		"no signing key":      strings.Replace(base, "[[keys.signing]]\nfile = \"k.pem\"\ncreated = 2027-01-01T00:00:00Z\n", "", 1),
	}
	cases["bare default"] = base + "\n[localpart]\ntemplate = \"{user}\"\n"
	cases["two bare hosts"] = base + "\n[localpart.hosts]\n\"a.example\" = \"{user}\"\n\"b.example\" = \"x.{user}\"\n"
	cases["unknown placeholder"] = base + "\n[localpart]\ntemplate = \"{user}={host}{id}\"\n"
	cases["db mode no key"] = strings.Replace(base, "issuer = ", "mode = \"sqlite\"\nissuer = ", 1)
	for name, body := range cases {
		if _, err := load(t, body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSymmetricKey(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "g")
	os.WriteFile(good, []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"), 0o600)
	if k, err := ReadSymmetricKey(good); err != nil || len(k) != 32 {
		t.Fatalf("%v %d", err, len(k))
	}
	short := filepath.Join(dir, "s")
	os.WriteFile(short, []byte("AAAA"), 0o600)
	if _, err := ReadSymmetricKey(short); err == nil {
		t.Error("short key accepted")
	}
}

func TestLocalpartHosts(t *testing.T) {
	c, err := load(t, base+"\n[localpart.hosts]\n\"mi.example.org\" = \"{user}\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Localpart.For("mi.example.org") != "{user}" || c.Localpart.For("x") != "{user}={host}" {
		t.Fatalf("%+v", c.Localpart)
	}
}

func TestGatesOff(t *testing.T) {
	c, err := load(t, base+"\n[gates]\nreject_bots = false\nper_host_per_day = 0\n")
	if err != nil {
		t.Fatal(err)
	}
	if *c.Gates.RejectBots || *c.Gates.PerHostPerDay != 0 || *c.Gates.GlobalPerHour != 30 {
		t.Fatalf("%+v", c.Gates)
	}
	if _, err := load(t, base+"\n[servers]\nmode = \"allowlist\"\n"); err == nil {
		t.Error("empty allowlist accepted")
	}
}

func TestAllowPrivateHosts(t *testing.T) {
	c, err := load(t, base+"\n[servers]\nallow_private_hosts = [\"Cheripia.Lab.Example.\", \"127.0.0.1\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Servers.AllowPrivateHosts) != 2 || c.Servers.AllowPrivateHosts[0] != "cheripia.lab.example" {
		t.Fatalf("%v", c.Servers.AllowPrivateHosts)
	}
	for _, bad := range []string{"*.lab.example", "https://lab.example", "lab.example:443", "lab.example/path", "", "lab_example"} {
		body := base + "\n[servers]\nallow_private_hosts = [\"" + bad + "\"]\n"
		if _, err := load(t, body); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestOnDead(t *testing.T) {
	// Defaults: none everywhere.
	c, err := load(t, base)
	if err != nil {
		t.Fatal(err)
	}
	if c.OnDead.Any() || c.OnDead.Action("suspended") != "none" ||
		c.OnDead.Action("memorial") != "none" || c.OnDead.Action("host_gone") != "none" {
		t.Fatalf("on_dead defaults %+v", c.OnDead)
	}
	db := strings.Replace(base, "issuer = ", "mode = \"sqlite\"\nissuer = ", 1) +
		"\n[database]\npath = \"bridge.db\"\n"
	db = strings.Replace(db, "sub_key_file = \"s\"", "sub_key_file = \"s\"\nupstream_key_file = \"u\"", 1)
	matrix := "\n[matrix]\nbase_url = \"https://example.org\"\nserver_name = \"example.org\"\n" +
		"admin_token_file = \"t\"\nadmin_user_id = \"@admin:example.org\"\nprotect = [\"@alice:example.org\"]\n"
	c, err = load(t, db+"\n[on_dead]\nsuspended = \"lock\"\ndeleted = \"logout\"\n"+matrix)
	if err != nil {
		t.Fatal(err)
	}
	if c.OnDead.Action("suspended") != "lock" || c.OnDead.Action("memorial") != "logout" ||
		c.OnDead.Action("host_gone") != "none" || !c.OnDead.Any() {
		t.Fatalf("on_dead %+v", c.OnDead)
	}
	for name, body := range map[string]string{
		"deactivate not offered": db + "\n[on_dead]\ndeleted = \"deactivate\"\n" + matrix,
		"unknown action":         db + "\n[on_dead]\nsuspended = \"ban\"\n" + matrix,
		"stateless lock":         base + "\n[on_dead]\nsuspended = \"lock\"\n" + matrix,
		"lock without matrix":    db + "\n[on_dead]\nsuspended = \"lock\"\n",
		"logout without token":   db + "\n[on_dead]\ndeleted = \"logout\"\n[matrix]\nbase_url = \"https://example.org\"\nserver_name = \"example.org\"\n",
		"bad protect":            db + "\n[matrix]\nprotect = [\"alice\"]\n",
		"bad admin user":         db + "\n[matrix]\nadmin_user_id = \"admin\"\n",
		"bad base url":           db + "\n[on_dead]\nsuspended = \"lock\"\n[matrix]\nbase_url = \"example.org\"\nserver_name = \"example.org\"\nadmin_token_file = \"t\"\n",
	} {
		if _, err := load(t, body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// none everywhere needs no matrix section, even in DB mode.
	if _, err := load(t, db+"\n[on_dead]\nsuspended = \"none\"\n"); err != nil {
		t.Errorf("none without matrix refused: %v", err)
	}
}

func TestSessionWindows(t *testing.T) {
	c, err := load(t, base)
	if err != nil {
		t.Fatal(err)
	}
	if *c.Session.LinkFreshMinutes != 60 || *c.Session.DestructiveFreshMinutes != 15 {
		t.Fatalf("session defaults %+v", c.Session)
	}
	c, err = load(t, base+"\n[session]\nlink_fresh_minutes = 30\ndestructive_fresh_minutes = 5\n")
	if err != nil {
		t.Fatal(err)
	}
	if *c.Session.LinkFreshMinutes != 30 || *c.Session.DestructiveFreshMinutes != 5 {
		t.Fatalf("session windows %+v", c.Session)
	}
	// Zero could never be satisfied (re-authentication is followed by
	// repeating the operation), and past the session's own 30 days the
	// window means nothing.
	for name, body := range map[string]string{
		"zero link":        base + "\n[session]\nlink_fresh_minutes = 0\n",
		"negative unlink":  base + "\n[session]\ndestructive_fresh_minutes = -1\n",
		"past session ttl": base + "\n[session]\nlink_fresh_minutes = 999999\n",
	} {
		if _, err := load(t, body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestUnlinkCooldownConfig(t *testing.T) {
	c, err := load(t, base)
	if err != nil {
		t.Fatal(err)
	}
	if *c.Gates.UnlinkCooldownDays != 7 {
		t.Fatalf("cooldown default %d", *c.Gates.UnlinkCooldownDays)
	}
	c, err = load(t, base+"\n[gates]\nunlink_cooldown_days = 0\n")
	if err != nil || *c.Gates.UnlinkCooldownDays != 0 {
		t.Fatalf("cooldown disabled: %+v %v", c.Gates, err)
	}
	if _, err := load(t, base+"\n[gates]\nunlink_cooldown_days = -1\n"); err == nil {
		t.Error("negative cooldown accepted")
	}
}

func TestUpstreamBudgetConfig(t *testing.T) {
	c, err := load(t, base)
	if err != nil {
		t.Fatal(err)
	}
	if *c.Upstream.MaxConcurrent != 32 || *c.Upstream.MaxConcurrentPerHost != 8 ||
		*c.Upstream.WebFingerCacheMinutes != 5 {
		t.Fatalf("upstream defaults %+v", c.Upstream)
	}
	c, err = load(t, base+"\n[upstream]\nmax_concurrent = 0\nmax_concurrent_per_host = 4\nwebfinger_cache_minutes = 10\n")
	if err != nil {
		t.Fatal(err)
	}
	if *c.Upstream.MaxConcurrent != 0 || *c.Upstream.MaxConcurrentPerHost != 4 ||
		*c.Upstream.WebFingerCacheMinutes != 10 {
		t.Fatalf("upstream settings %+v", c.Upstream)
	}
	for name, body := range map[string]string{
		"per host over global": base + "\n[upstream]\nmax_concurrent = 4\nmax_concurrent_per_host = 8\n",
		"negative global":      base + "\n[upstream]\nmax_concurrent = -1\n",
		"negative per host":    base + "\n[upstream]\nmax_concurrent_per_host = -1\n",
		"webfinger zero":       base + "\n[upstream]\nwebfinger_cache_minutes = 0\n",
		"webfinger too long":   base + "\n[upstream]\nwebfinger_cache_minutes = 61\n",
	} {
		if _, err := load(t, body); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestMatrixAdminRoom(t *testing.T) {
	full := `
[server]
issuer = "https://auth.example"
mode = "sqlite"
[keys]
cookie_key_file = "c"
code_key_file = "d"
sub_key_file = "s"
upstream_key_file = "u"
[[keys.signing]]
file = "k.pem"
created = 2027-01-01T00:00:00Z
[[clients]]
id = "fedi-bridge"
secret_file = "x"
redirect_uris = ["https://example.org/_tuwunel/sso/callback/fedi-bridge"]
[database]
path = "bridge.db"
[matrix]
base_url = "https://example.org"
server_name = "example.org"
admin_token_file = "t"
admin_room_id = "!room:example.org"
`
	c, err := load(t, full)
	if err != nil {
		t.Fatal(err)
	}
	if !c.MatrixSelfLink() {
		t.Error("self-link not offered with every piece configured")
	}
	// A DNS-named base_url keeps its own Host; a loopback/IP one
	// defaults the Host header to server_name, since a proxy
	// reached by address routes by virtual host name.
	if c.Matrix.HostHeader != "" {
		t.Errorf("host_header %q for DNS base_url, want empty", c.Matrix.HostHeader)
	}
	loopback := strings.Replace(full,
		`base_url = "https://example.org"`, `base_url = "http://127.0.0.1:8080"`, 1)
	loopback = strings.Replace(loopback,
		`server_name = "example.org"`, `server_name = "matrix.example.org"`, 1)
	c, err = load(t, loopback)
	if err != nil {
		t.Fatal(err)
	}
	if c.Matrix.HostHeader != "matrix.example.org" {
		t.Errorf("host_header %q for loopback base_url, want server_name", c.Matrix.HostHeader)
	}
	// An explicit host_header wins over the default.
	c, err = load(t, loopback+`host_header = "other.example"`+"\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Matrix.HostHeader != "other.example" {
		t.Errorf("explicit host_header %q, want other.example", c.Matrix.HostHeader)
	}
	// Malformed values and a host_header without base_url are refused.
	for _, bad := range []string{"https://matrix.example.org", "matrix example.org", "matrix.example.org/path"} {
		if _, err := load(t, loopback+`host_header = "`+bad+`"`+"\n"); err == nil {
			t.Errorf("host_header %q accepted", bad)
		}
	}
	noBase := strings.Replace(loopback, `base_url = "http://127.0.0.1:8080"`+"\n", "", 1)
	if _, err := load(t, noBase+`host_header = "matrix.example.org"`+"\n"); err == nil {
		t.Error("host_header without base_url accepted")
	}
	// An alias is not a room ID, and stateless cannot self-link.
	if _, err := load(t, strings.Replace(full, "!room:example.org", "#admins:example.org", 1)); err == nil {
		t.Error("admin room alias accepted")
	}
	stateless := strings.Replace(full, `mode = "sqlite"`, `mode = "stateless"`, 1)
	if _, err := load(t, stateless); err == nil {
		t.Error("admin_room_id accepted in stateless mode")
	}
	// Any missing piece turns the choice off.
	for _, drop := range []string{"base_url", "server_name", "admin_token_file", "admin_room_id"} {
		var lines []string
		for _, l := range strings.Split(full, "\n") {
			if !strings.HasPrefix(l, drop+" ") {
				lines = append(lines, l)
			}
		}
		c, err := load(t, strings.Join(lines, "\n"))
		if err != nil {
			t.Fatalf("without %s: %v", drop, err)
		}
		if c.MatrixSelfLink() {
			t.Errorf("self-link offered without %s", drop)
		}
	}
}
