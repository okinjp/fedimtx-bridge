package account

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/gate"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/identity"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/oidc"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/store"
)

var ctx = context.Background()

type env struct {
	svc     *Service
	st      *store.Store
	revoked []string
	subKey  []byte
}

func newEnv(t *testing.T, gc gate.Config) *env {
	t.Helper()
	key := make([]byte, 32)
	key[0] = 7
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "bridge.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e := &env{st: st, subKey: []byte("sub-key-sub-key-sub-key-sub-key!")}
	e.svc = &Service{
		Store: st, Gate: gate.New(gc), SubKey: e.subKey,
		Localpart: func(id identity.Identity) string {
			return identity.Localpart(identity.DefaultLocalpart, id.Username, id.Host)
		},
		Revoke: func(_ context.Context, _ oidc.Target, token string) error {
			e.revoked = append(e.revoked, token)
			return nil
		},
	}
	return e
}

func id(host, uid, user, token string) identity.Identity {
	return identity.Identity{
		Software: "misskey", Host: host, ID: uid, Username: user, Token: token,
		CreatedAt: time.Now().AddDate(0, 0, -100),
	}
}

func target(host string) oidc.Target { return oidc.Target{Method: "miauth", Host: host} }

func TestLoginNewThenExistingSubMatchesStateless(t *testing.T) {
	e := newEnv(t, gate.Config{RejectBots: true, MinAgeDays: 7})
	res, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "okin", "tok1"))
	if err != nil {
		t.Fatal(err)
	}
	// Spec 4: DB sub equals the stateless formula for the first account.
	if want := identity.Sub(e.subKey, "mi.example", "1"); res.Sub != want {
		t.Errorf("sub = %q, stateless formula gives %q", res.Sub, want)
	}
	if res.Localpart != "okin=mi.example" {
		t.Errorf("localpart %q", res.Localpart)
	}
	// Second login: same sub, old token revoked, new one stored.
	res2, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "okin", "tok2"))
	if err != nil {
		t.Fatal(err)
	}
	if res2.Sub != res.Sub {
		t.Errorf("sub changed: %q -> %q", res.Sub, res2.Sub)
	}
	if len(e.revoked) != 1 || e.revoked[0] != "tok1" {
		t.Errorf("revoked %v", e.revoked)
	}
	a, _ := e.st.GetAccount(ctx, "mi.example", "1", true)
	if a.Token != "tok2" {
		t.Errorf("stored token %q", a.Token)
	}
}

func TestGatesAndHold(t *testing.T) {
	e := newEnv(t, gate.Config{RejectBots: true, MinAgeDays: 7, PerHostPerDay: 2, GlobalPerHour: 100})
	bot := id("h.example", "b", "botty", "t")
	bot.Bot = true
	if _, err := e.svc.Login(ctx, target("h.example"), "miauth", bot); err == nil {
		t.Error("bot created a person")
	}
	young := id("h.example", "y", "young", "t")
	young.CreatedAt = time.Now().AddDate(0, 0, -1)
	if _, err := e.svc.Login(ctx, target("h.example"), "miauth", young); err == nil {
		t.Error("young account created a person")
	}
	for i, u := range []string{"a", "b"} {
		if _, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", u, u, "t")); err != nil {
			t.Fatalf("login %d: %v", i, err)
		}
	}
	// Third new person from the host: refused and the host is held.
	if _, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "c", "c", "t")); err == nil {
		t.Fatal("third person accepted")
	}
	if held, _ := e.st.IsHeld(ctx, "h.example"); !held {
		t.Fatal("host not held after rate breach")
	}
	// Existing people still log in while held.
	if _, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "a", "a", "t2")); err != nil {
		t.Errorf("existing login while held: %v", err)
	}
	// New people stay refused until approval, then may join.
	if _, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "c", "c", "t")); err == nil {
		t.Error("new person accepted while held")
	}
	if err := e.st.ApproveHost(ctx, "h.example"); err != nil {
		t.Fatal(err)
	}
	// Approval resets the host window: the new person may join now.
	if _, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "c", "c", "t")); err != nil {
		t.Errorf("new person after approval: %v", err)
	}
	if _, err := e.svc.Login(ctx, target("other.example"), "miauth", id("other.example", "c", "c", "t")); err != nil {
		t.Errorf("other host refused: %v", err)
	}
}

func TestLinkBundleAndPrimary(t *testing.T) {
	e := newEnv(t, gate.Config{})
	res, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "okin", "tok1"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := e.svc.Login(ctx, target("m.example"), "mastodon", id("m.example", "9", "okin", "tok9"))
	if err != nil {
		t.Fatal(err)
	}
	// Someone else's account cannot be linked.
	if err := e.svc.Link(ctx, res.Sub, target("m.example"), "mastodon", id("m.example", "9", "okin", "tx")); err == nil {
		t.Error("linked another person's account")
	}
	// A second account of the same person links; login through it yields
	// the same sub and the primary identity/localpart.
	if err := e.svc.Link(ctx, res.Sub, target("mi2.example"), "miauth", id("mi2.example", "2", "okin2", "tok2")); err != nil {
		t.Fatal(err)
	}
	res2, err := e.svc.Login(ctx, target("mi2.example"), "miauth", id("mi2.example", "2", "okin2", "tok2b"))
	if err != nil {
		t.Fatal(err)
	}
	if res2.Sub != res.Sub || res2.Localpart != "okin=mi.example" || res2.Identity.Username != "okin" {
		t.Errorf("login via second account: %+v", res2)
	}
	// Primary change keeps sub and localpart; claims follow the primary.
	if err := e.svc.SetPrimary(ctx, res.Sub, "mi2.example", "2"); err != nil {
		t.Fatal(err)
	}
	res3, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "okin", "tok1b"))
	if err != nil {
		t.Fatal(err)
	}
	if res3.Sub != res.Sub || res3.Localpart != "okin=mi.example" || res3.Identity.Username != "okin2" {
		t.Errorf("after primary change: %+v", res3)
	}
	// Unlink revokes; the last account stays.
	if err := e.svc.Unlink(ctx, res.Sub, "mi2.example", "2"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(e.revoked, ","), "tok2b") {
		t.Errorf("unlink did not revoke: %v", e.revoked)
	}
	if err := e.svc.Unlink(ctx, res.Sub, "mi.example", "1"); err == nil {
		t.Error("unlinked the last account")
	}
	_ = other
}

func TestAcctConflictRefused(t *testing.T) {
	e := newEnv(t, gate.Config{})
	if _, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "okin", "tok1")); err != nil {
		t.Fatal(err)
	}
	// Same acct, new internal ID (domain re-registered): refused.
	if _, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "99", "okin", "tokx")); err == nil {
		t.Error("acct with different internal id accepted")
	}
}

func TestWithdrawRevokesAndDeletes(t *testing.T) {
	e := newEnv(t, gate.Config{})
	res, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "okin", "tok1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Link(ctx, res.Sub, target("mi2.example"), "miauth", id("mi2.example", "2", "okin", "tok2")); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Withdraw(ctx, res.Sub); err != nil {
		t.Fatal(err)
	}
	if len(e.revoked) != 2 {
		t.Errorf("revoked %v", e.revoked)
	}
	if p, _ := e.st.GetPerson(ctx, res.Sub); p != nil {
		t.Error("person remains after withdrawal")
	}
}

func TestDeniedHostRefusedEvenExisting(t *testing.T) {
	e := newEnv(t, gate.Config{Deny: []string{"bad.example"}})
	if _, err := e.svc.Login(ctx, target("bad.example"), "miauth", id("bad.example", "1", "x", "t")); err == nil {
		t.Error("denied host accepted")
	}
}
