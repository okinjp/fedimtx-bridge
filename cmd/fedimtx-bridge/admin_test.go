package main

import (
	"context"
	"encoding/base64"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/okinjp/fedimtx-bridge/internal/identity"
	"github.com/okinjp/fedimtx-bridge/internal/store"
)

// seedAdmin makes a config and a DB with one person and a held host.
func seedAdmin(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	key := make([]byte, 32)
	key[0] = 7
	keyFile := filepath.Join(dir, "upstream.key")
	os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600)
	dbPath := filepath.Join(dir, "bridge.db")
	st, err := store.OpenSQLite(context.Background(), dbPath, key)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	p := store.Person{Sub: "sub-abc", Localpart: "alice=mi.example"}
	a := store.Account{
		Host: "mi.example", ID: "1", Acct: "alice@mi.example", Username: "alice",
		Software: "misskey", Method: "miauth", Token: "tok",
		Profile: identity.Identity{Software: "misskey", Host: "mi.example", ID: "1", Username: "alice"},
	}
	if _, err := st.CreatePerson(context.Background(), p, a); err != nil {
		t.Fatal(err)
	}
	if err := st.HoldHost(context.Background(), "spam.example", "rate"); err != nil {
		t.Fatal(err)
	}
	cfg := `
[server]
issuer = "https://auth.example"
mode = "sqlite"
[keys]
cookie_key_file = "c"
code_key_file = "d"
sub_key_file = "s"
upstream_key_file = "` + keyFile + `"
[[keys.signing]]
file = "k.pem"
created = 2027-01-01T00:00:00Z
[[clients]]
id = "fedi-bridge"
secret_file = "x"
redirect_uris = ["https://example.org/_tuwunel/sso/callback/fedi-bridge"]
[database]
path = "` + dbPath + `"
[matrix]
server_name = "example.org"
`
	cfgPath := filepath.Join(dir, "config.toml")
	os.WriteFile(cfgPath, []byte(cfg), 0o600)
	return cfgPath
}

func capture(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	err := fn()
	w.Close()
	os.Stdout = old
	out, _ := io.ReadAll(r)
	return string(out), err
}

func TestAdminWhois(t *testing.T) {
	cfg := seedAdmin(t)
	out, err := capture(t, func() error {
		return admin("whois", []string{"-config", cfg, "@alice@mi.example"})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"sub: sub-abc",
		"associate: !admin query oauth associate fedi-bridge @alice=mi.example:example.org --claim sub=sub-abc",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("whois output missing %q:\n%s", want, out)
		}
	}
	// An existing Matrix account can be named for the associate line.
	out, err = capture(t, func() error {
		return admin("whois", []string{"@alice@mi.example", "@existing:example.org", "-config", cfg})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "associate fedi-bridge @existing:example.org --claim sub=sub-abc") {
		t.Errorf("whois with existing account:\n%s", out)
	}
	if err := admin("whois", []string{"-config", cfg, "@nobody@mi.example"}); err == nil {
		t.Error("unknown acct accepted")
	}
}

func TestAdminHeldAndSetMatrixUser(t *testing.T) {
	cfg := seedAdmin(t)
	out, err := capture(t, func() error {
		return admin("held", []string{"-config", cfg, "list"})
	})
	if err != nil || !strings.Contains(out, "spam.example") || !strings.Contains(out, "held") {
		t.Fatalf("held list %q %v", out, err)
	}
	out, err = capture(t, func() error {
		return admin("held", []string{"-config", cfg, "approve", "spam.example"})
	})
	if err != nil || !strings.Contains(out, "approved spam.example") {
		t.Fatalf("held approve %q %v", out, err)
	}
	if err := admin("held", []string{"-config", cfg, "approve", "other.example"}); err == nil {
		t.Error("approving a host that is not held accepted")
	}
	out, err = capture(t, func() error {
		return admin("set-matrix-user", []string{"-config", cfg, "@alice@mi.example", "@existing:example.org"})
	})
	if err != nil || !strings.Contains(out, "@existing:example.org") {
		t.Fatalf("set-matrix-user %q %v", out, err)
	}
	out, err = capture(t, func() error {
		return admin("whois", []string{"-config", cfg, "@alice@mi.example"})
	})
	if err != nil || !strings.Contains(out, "matrix user: @existing:example.org") {
		t.Fatalf("whois after set-matrix-user %q %v", out, err)
	}
	if err := admin("set-matrix-user", []string{"-config", cfg, "@alice@mi.example", "existing"}); err == nil {
		t.Error("bad Matrix user ID accepted")
	}
}

// revoke-sessions bumps the generation so every issued bridge session
// stops working at once (spec 5); whois shows the generation.
func TestAdminRevokeSessions(t *testing.T) {
	cfg := seedAdmin(t)
	out, err := capture(t, func() error {
		return admin("whois", []string{"-config", cfg, "@alice@mi.example"})
	})
	if err != nil || !strings.Contains(out, "session generation: 1") {
		t.Fatalf("whois generation %q %v", out, err)
	}
	out, err = capture(t, func() error {
		return admin("revoke-sessions", []string{"-config", cfg, "@alice@mi.example"})
	})
	if err != nil || !strings.Contains(out, "generation 2") {
		t.Fatalf("revoke-sessions %q %v", out, err)
	}
	out, err = capture(t, func() error {
		return admin("whois", []string{"-config", cfg, "@alice@mi.example"})
	})
	if err != nil || !strings.Contains(out, "session generation: 2") {
		t.Fatalf("whois after revoke %q %v", out, err)
	}
	if err := admin("revoke-sessions", []string{"-config", cfg, "@nobody@mi.example"}); err == nil {
		t.Error("revoke-sessions for unknown acct accepted")
	}
}

func TestOAuthDeletePrintsLine(t *testing.T) {
	out, err := capture(t, func() error {
		return oauthDeleteCmd([]string{"@existing:example.org"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "!admin query oauth delete @existing:example.org --force") {
		t.Errorf("output %q", out)
	}
	if !strings.Contains(out, "does not unlink") {
		t.Errorf("output %q lacks the does-not-unlink note", out)
	}
	if err := oauthDeleteCmd([]string{"existing"}); err == nil {
		t.Error("oauth-delete accepted a non-Matrix ID")
	}
	if err := associateCmd([]string{"@alice@mi.example"}); err == nil {
		t.Error("associate accepted a missing Matrix ID")
	}
}
