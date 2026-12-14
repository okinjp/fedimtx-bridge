package account

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/okinjp/fedimtx-bridge/internal/gate"
	"github.com/okinjp/fedimtx-bridge/internal/identity"
	"github.com/okinjp/fedimtx-bridge/internal/oidc"
	"github.com/okinjp/fedimtx-bridge/internal/store"
)

var ctx = context.Background()

type env struct {
	svc           *Service
	st            *store.Store
	revoked       []string
	revokeTargets []oidc.Target
	subKey        []byte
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
		Revoke: func(_ context.Context, t oidc.Target, token string) error {
			e.revoked = append(e.revoked, token)
			e.revokeTargets = append(e.revokeTargets, t)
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
	res, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "alice", "tok1"), true)
	if err != nil {
		t.Fatal(err)
	}
	// Spec 4: DB sub equals the stateless formula for the first account.
	if want := identity.Sub(e.subKey, "mi.example", "1"); res.Sub != want {
		t.Errorf("sub = %q, stateless formula gives %q", res.Sub, want)
	}
	if res.Localpart != "alice=mi.example" {
		t.Errorf("localpart %q", res.Localpart)
	}
	// Second login: same sub, old token revoked, new one stored.
	res2, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "alice", "tok2"), true)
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
	if _, err := e.svc.Login(ctx, target("h.example"), "miauth", bot, true); err == nil {
		t.Error("bot created a person")
	}
	young := id("h.example", "y", "young", "t")
	young.CreatedAt = time.Now().AddDate(0, 0, -1)
	if _, err := e.svc.Login(ctx, target("h.example"), "miauth", young, true); err == nil {
		t.Error("young account created a person")
	}
	for i, u := range []string{"a", "b"} {
		if _, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", u, u, "t"), true); err != nil {
			t.Fatalf("login %d: %v", i, err)
		}
	}
	// Third new person from the host: refused and the host is held.
	if _, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "c", "c", "t"), true); err == nil {
		t.Fatal("third person accepted")
	}
	if held, _ := e.st.IsHeld(ctx, "h.example"); !held {
		t.Fatal("host not held after rate breach")
	}
	// Existing people still log in while held.
	if _, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "a", "a", "t2"), true); err != nil {
		t.Errorf("existing login while held: %v", err)
	}
	// New people stay refused until approval, then may join.
	if _, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "c", "c", "t"), true); err == nil {
		t.Error("new person accepted while held")
	}
	if err := e.st.ApproveHost(ctx, "h.example"); err != nil {
		t.Fatal(err)
	}
	// Approval resets the host window: the new person may join now.
	if _, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "c", "c", "t"), true); err != nil {
		t.Errorf("new person after approval: %v", err)
	}
	if _, err := e.svc.Login(ctx, target("other.example"), "miauth", id("other.example", "c", "c", "t"), true); err != nil {
		t.Errorf("other host refused: %v", err)
	}
}

func TestLinkBundleAndPrimary(t *testing.T) {
	e := newEnv(t, gate.Config{})
	res, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "alice", "tok1"), true)
	if err != nil {
		t.Fatal(err)
	}
	other, err := e.svc.Login(ctx, target("m.example"), "mastodon", id("m.example", "9", "alice", "tok9"), true)
	if err != nil {
		t.Fatal(err)
	}
	// Someone else's account cannot be linked.
	if err := e.svc.Link(ctx, res.Sub, target("m.example"), "mastodon", id("m.example", "9", "alice", "tx")); err == nil {
		t.Error("linked another person's account")
	}
	// A second account of the same person links; login through it yields
	// the same sub and the primary identity/localpart.
	if err := e.svc.Link(ctx, res.Sub, target("mi2.example"), "miauth", id("mi2.example", "2", "alice2", "tok2")); err != nil {
		t.Fatal(err)
	}
	res2, err := e.svc.Login(ctx, target("mi2.example"), "miauth", id("mi2.example", "2", "alice2", "tok2b"), true)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Sub != res.Sub || res2.Localpart != "alice=mi.example" || res2.Identity.Username != "alice" {
		t.Errorf("login via second account: %+v", res2)
	}
	// Primary change keeps sub and localpart; claims follow the primary.
	if err := e.svc.SetPrimary(ctx, res.Sub, "mi2.example", "2"); err != nil {
		t.Fatal(err)
	}
	res3, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "alice", "tok1b"), true)
	if err != nil {
		t.Fatal(err)
	}
	if res3.Sub != res.Sub || res3.Localpart != "alice=mi.example" || res3.Identity.Username != "alice2" {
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
	if _, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "alice", "tok1"), true); err != nil {
		t.Fatal(err)
	}
	// Same acct, new internal ID (domain re-registered): refused.
	if _, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "99", "alice", "tokx"), true); err == nil {
		t.Error("acct with different internal id accepted")
	}
}

func TestWithdrawRevokesAndDeletes(t *testing.T) {
	e := newEnv(t, gate.Config{})
	res, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "alice", "tok1"), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Link(ctx, res.Sub, target("mi2.example"), "miauth", id("mi2.example", "2", "alice", "tok2")); err != nil {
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
	if _, err := e.svc.Login(ctx, target("bad.example"), "miauth", id("bad.example", "1", "x", "t"), true); err == nil {
		t.Error("denied host accepted")
	}
}

// Mastodon with LOCAL_DOMAIN != WEB_DOMAIN: the account is stored under
// the canonical domain, but api_host keeps the server the API lives on,
// so liveness and revokes do not go to the bare domain.
func TestAPIHostStoredForCanonicalDomain(t *testing.T) {
	e := newEnv(t, gate.Config{})
	// Precondition: canonical and API hosts really differ.
	if "local.example" == "web.example" {
		t.Fatal("precondition")
	}
	tgt := oidc.Target{Method: "mastodon", Host: "local.example", APIHost: "web.example"}
	res, err := e.svc.Login(ctx, tgt, "mastodon", id("local.example", "1", "Alice", "tok1"), true)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := e.st.GetAccount(ctx, "local.example", "1", false)
	if a == nil || a.Host != "local.example" || a.APIHost != "web.example" || a.Acct != "Alice@local.example" {
		t.Fatalf("stored account: %+v", a)
	}
	// sub and localpart still derive from the canonical host, and the
	// username keeps the upstream's case.
	if want := identity.Sub(e.subKey, "local.example", "1"); res.Sub != want {
		t.Errorf("sub %q, want %q", res.Sub, want)
	}
	if res.Localpart != "alice=local.example" || res.Identity.Username != "Alice" {
		t.Errorf("localpart/username: %q %q", res.Localpart, res.Identity.Username)
	}
	// A target that still names the server in Host (no APIHost settled)
	// is stored the same way.
	res2, err := e.svc.Login(ctx, oidc.Target{Method: "mastodon", Host: "web2.example"},
		"mastodon", id("local2.example", "2", "alice", "tok2"), true)
	if err != nil {
		t.Fatal(err)
	}
	_ = res2
	a2, _ := e.st.GetAccount(ctx, "local2.example", "2", false)
	if a2 == nil || a2.APIHost != "web2.example" {
		t.Fatalf("fallback stored account: %+v", a2)
	}
}

// Rows stored before api_host was recorded repair themselves on the next
// login, and that login's old-token revoke already goes to the API host.
func TestAPIHostSelfHealsOnRelogin(t *testing.T) {
	e := newEnv(t, gate.Config{})
	// Pre-fix row: canonical host only, api_host empty.
	if _, err := e.svc.Login(ctx, oidc.Target{Method: "mastodon", Host: "local.example"},
		"mastodon", id("local.example", "1", "alice", "tok1"), true); err != nil {
		t.Fatal(err)
	}
	a, _ := e.st.GetAccount(ctx, "local.example", "1", false)
	if a == nil || a.APIHost != "" {
		t.Fatalf("precondition stored account: %+v", a)
	}
	tgt := oidc.Target{Method: "mastodon", Host: "local.example", APIHost: "web.example"}
	if _, err := e.svc.Login(ctx, tgt, "mastodon", id("local.example", "1", "alice", "tok2"), true); err != nil {
		t.Fatal(err)
	}
	a, _ = e.st.GetAccount(ctx, "local.example", "1", false)
	if a == nil || a.APIHost != "web.example" {
		t.Fatalf("after re-login: %+v", a)
	}
	if len(e.revokeTargets) != 1 || e.revokeTargets[0].APIHostOrHost() != "web.example" {
		t.Errorf("old-token revoke target: %+v", e.revokeTargets)
	}
}

// Acct case folding at login: a case variant with a new internal ID is
// refused; the same account with changed username case logs in as itself.
func TestAcctCaseFoldLogin(t *testing.T) {
	e := newEnv(t, gate.Config{})
	res, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "Alice", "tok1"), true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "99", "alice", "tokx"), true); err == nil {
		t.Error("case-variant acct with different internal id accepted")
	}
	res2, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "alice", "tok2"), true)
	if err != nil {
		t.Fatalf("same account, changed case: %v", err)
	}
	if res2.Sub != res.Sub || res2.Localpart != res.Localpart {
		t.Errorf("identity moved: %+v vs %+v", res2, res)
	}
}

// Two usernames that character replacement folds onto one localpart get
// distinct Matrix localparts; the first person's never moves.
func TestLocalpartCollisionLogin(t *testing.T) {
	e := newEnv(t, gate.Config{})
	// Precondition: the pair really collides after replacement.
	la := identity.Localpart(identity.DefaultLocalpart, "a:b", "h.example")
	lb := identity.Localpart(identity.DefaultLocalpart, "a_b", "h.example")
	if la != lb {
		t.Fatalf("precondition: %q vs %q", la, lb)
	}
	res1, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "1", "a:b", "t1"), true)
	if err != nil {
		t.Fatal(err)
	}
	res2, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "2", "a_b", "t2"), true)
	if err != nil {
		t.Fatal(err)
	}
	if res1.Localpart != la || res2.Localpart != la+"-2" || res1.Sub == res2.Sub {
		t.Errorf("localparts: %q %q", res1.Localpart, res2.Localpart)
	}
	res1b, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "1", "a:b", "t1b"), true)
	if err != nil || res1b.Localpart != la {
		t.Errorf("first localpart moved: %q %v", res1b.Localpart, err)
	}
}

// Step-up re-authentication (spec 5) only counts with an account
// already linked to the person. Someone else's account, or an unknown
// one, is refused and its token given back; a linked account rotates
// its stored token like a login.
func TestReauthRequiresLinkedAccount(t *testing.T) {
	e := newEnv(t, gate.Config{})
	res, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "alice", "tok1"), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Link(ctx, res.Sub, target("mi2.example"), "miauth", id("mi2.example", "2", "alice", "tok2")); err != nil {
		t.Fatal(err)
	}
	other, err := e.svc.Login(ctx, target("m.example"), "mastodon", id("m.example", "9", "other", "tok9"), true)
	if err != nil {
		t.Fatal(err)
	}
	if other.Sub == res.Sub {
		t.Fatal("precondition: other person shares the sub")
	}

	// A linked account re-authenticates; the old token is revoked and
	// the new one stored, the generation does not move.
	gen, err := e.svc.Reauth(ctx, res.Sub, target("mi2.example"), "miauth", id("mi2.example", "2", "alice", "tok2b"))
	if err != nil {
		t.Fatal(err)
	}
	if gen != res.SessionGen {
		t.Errorf("generation moved on reauth: %d -> %d", res.SessionGen, gen)
	}
	a, _ := e.st.GetAccount(ctx, "mi2.example", "2", true)
	if a.Token != "tok2b" || !strings.Contains(strings.Join(e.revoked, ","), "tok2") {
		t.Errorf("reauth token rotation: stored=%q revoked=%v", a.Token, e.revoked)
	}

	// Someone else's account does not re-authenticate this person, and
	// the token it issued is given back, not kept.
	if _, err := e.svc.Reauth(ctx, res.Sub, target("m.example"), "mastodon", id("m.example", "9", "other", "tokX")); err == nil {
		t.Error("reauth with someone else's account accepted")
	}
	if !strings.Contains(strings.Join(e.revoked, ","), "tokX") {
		t.Errorf("refused reauth token not revoked: %v", e.revoked)
	}
	// An account the bridge does not know is refused the same way.
	if _, err := e.svc.Reauth(ctx, res.Sub, target("mi.example"), "miauth", id("mi.example", "77", "new", "tokY")); err == nil {
		t.Error("reauth with unknown account accepted")
	}
	if !strings.Contains(strings.Join(e.revoked, ","), "tokY") {
		t.Errorf("unknown reauth token not revoked: %v", e.revoked)
	}
}

// Withdrawal and re-registration (spec 5): the same first account
// reproduces the same sub, so the session generation must move or a
// session issued before withdrawal would revive for the new person.
func TestWithdrawReregisterSessionGeneration(t *testing.T) {
	e := newEnv(t, gate.Config{})
	res, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "alice", "tok1"), true)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := e.svc.SessionValid(ctx, res.Sub, res.SessionGen); !ok {
		t.Fatal("precondition: fresh session not valid")
	}
	if err := e.svc.Withdraw(ctx, res.Sub); err != nil {
		t.Fatal(err)
	}
	if ok, _ := e.svc.SessionValid(ctx, res.Sub, res.SessionGen); ok {
		t.Error("session still valid after withdrawal")
	}
	res2, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "alice", "tok2"), true)
	if err != nil {
		t.Fatal(err)
	}
	// Precondition: the sub really did come back, so only the
	// generation can tell the old session apart.
	if res2.Sub != res.Sub {
		t.Fatalf("precondition: sub changed %q -> %q", res.Sub, res2.Sub)
	}
	if res2.SessionGen == res.SessionGen {
		t.Errorf("generation did not move: %d", res2.SessionGen)
	}
	if ok, _ := e.svc.SessionValid(ctx, res.Sub, res.SessionGen); ok {
		t.Error("pre-withdrawal session revived after re-registration")
	}
	if ok, _ := e.svc.SessionValid(ctx, res2.Sub, res2.SessionGen); !ok {
		t.Error("new session not valid")
	}
}

// Unlink cooldown (spec 6): an unlinked account cannot create a new
// person or link to a different person for the cooldown, but linking
// back to the same person is exempt, and once the cooldown expires it
// may register again. The former person withdrawing does not lift it.
func TestUnlinkCooldown(t *testing.T) {
	e := newEnv(t, gate.Config{})
	now := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	e.st.WithClock(func() time.Time { return now })
	e.svc.Now = func() time.Time { return now }
	e.svc.UnlinkCooldown = 7 * 24 * time.Hour

	a, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "alice", "tok1"), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Link(ctx, a.Sub, target("mi2.example"), "miauth", id("mi2.example", "2", "alice", "tok2")); err != nil {
		t.Fatal(err)
	}
	b, err := e.svc.Login(ctx, target("m.example"), "mastodon", id("m.example", "9", "other", "tok9"), true)
	if err != nil {
		t.Fatal(err)
	}
	if b.Sub == a.Sub {
		t.Fatal("precondition: persons share a sub")
	}

	if err := e.svc.Unlink(ctx, a.Sub, "mi2.example", "2"); err != nil {
		t.Fatal(err)
	}
	// Same person: exempt, immediately.
	if err := e.svc.Link(ctx, a.Sub, target("mi2.example"), "miauth", id("mi2.example", "2", "alice", "tok2b")); err != nil {
		t.Fatalf("re-link to same person refused: %v", err)
	}
	// Unlink again; now the other paths are blocked.
	if err := e.svc.Unlink(ctx, a.Sub, "mi2.example", "2"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Link(ctx, b.Sub, target("mi2.example"), "miauth", id("mi2.example", "2", "alice", "tokX")); err == nil {
		t.Error("link to a different person accepted during cooldown")
	}
	if _, err := e.svc.Login(ctx, target("mi2.example"), "miauth", id("mi2.example", "2", "alice", "tokX"), true); err == nil {
		t.Error("new person creation accepted during cooldown")
	}
	// The former person withdrawing does not lift the cooldown.
	if err := e.svc.Withdraw(ctx, a.Sub); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Link(ctx, b.Sub, target("mi2.example"), "miauth", id("mi2.example", "2", "alice", "tokX")); err == nil {
		t.Error("link accepted after former person withdrew, still in cooldown")
	}
	// One second before expiry: still blocked.
	now = now.Add(7*24*time.Hour - time.Second)
	if _, err := e.svc.Login(ctx, target("mi2.example"), "miauth", id("mi2.example", "2", "alice", "tokX"), true); err == nil {
		t.Error("creation accepted just before cooldown expiry")
	}
	// At expiry: creation passes and the tombstone is gone.
	now = now.Add(time.Second)
	res, err := e.svc.Login(ctx, target("mi2.example"), "miauth", id("mi2.example", "2", "alice", "tok3"), true)
	if err != nil {
		t.Fatalf("creation at cooldown expiry refused: %v", err)
	}
	if res.Sub == a.Sub || res.Sub == b.Sub {
		t.Errorf("new person sub %q collides", res.Sub)
	}
	tomb, err := e.st.GetUnlinked(ctx, identity.UnlinkedHash(e.subKey, "mi2.example", "2"))
	if err != nil || tomb != nil {
		t.Errorf("tombstone after expiry and creation: %+v %v", tomb, err)
	}
}

// With the cooldown disabled (0), unlinking keeps no tombstone and the
// account may join a different person at once.
func TestUnlinkCooldownDisabled(t *testing.T) {
	e := newEnv(t, gate.Config{})
	e.svc.UnlinkCooldown = 0
	a, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "alice", "tok1"), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Link(ctx, a.Sub, target("mi2.example"), "miauth", id("mi2.example", "2", "alice", "tok2")); err != nil {
		t.Fatal(err)
	}
	b, err := e.svc.Login(ctx, target("m.example"), "mastodon", id("m.example", "9", "other", "tok9"), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Unlink(ctx, a.Sub, "mi2.example", "2"); err != nil {
		t.Fatal(err)
	}
	tomb, err := e.st.GetUnlinked(ctx, identity.UnlinkedHash(e.subKey, "mi2.example", "2"))
	if err != nil || tomb != nil {
		t.Errorf("tombstone kept while disabled: %+v %v", tomb, err)
	}
	if err := e.svc.Link(ctx, b.Sub, target("mi2.example"), "miauth", id("mi2.example", "2", "alice", "tokX")); err != nil {
		t.Errorf("link to different person refused while disabled: %v", err)
	}
}

// Withdrawal sets no cooldown (spec 6): the accounts of a withdrawn
// person may register again at once, even one that was unlinked and
// re-linked before. The session-generation tombstone still applies
// (covered by TestWithdrawReregisterSessionGeneration).
func TestWithdrawSetsNoCooldown(t *testing.T) {
	e := newEnv(t, gate.Config{})
	e.svc.UnlinkCooldown = 7 * 24 * time.Hour
	a, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "alice", "tok1"), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Link(ctx, a.Sub, target("mi2.example"), "miauth", id("mi2.example", "2", "alice", "tok2")); err != nil {
		t.Fatal(err)
	}
	// Unlink and re-link, so a tombstone existed for this account.
	if err := e.svc.Unlink(ctx, a.Sub, "mi2.example", "2"); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Link(ctx, a.Sub, target("mi2.example"), "miauth", id("mi2.example", "2", "alice", "tok2b")); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Withdraw(ctx, a.Sub); err != nil {
		t.Fatal(err)
	}
	// Both accounts register again immediately, as new people.
	if _, err := e.svc.Login(ctx, target("mi2.example"), "miauth", id("mi2.example", "2", "alice", "tok3"), true); err != nil {
		t.Errorf("re-registration after withdrawal refused: %v", err)
	}
	if _, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "alice", "tok4"), true); err != nil {
		t.Errorf("first account re-registration after withdrawal refused: %v", err)
	}
}

// The creation gates apply once, at person creation (spec 6): linking
// a bot or a young account to an existing person is accepted, because
// a legitimate move is indistinguishable from an abusive one. The
// server policy still applies to linking.
func TestLinkNotCreationGated(t *testing.T) {
	e := newEnv(t, gate.Config{RejectBots: true, MinAgeDays: 7, PerHostPerDay: 1, GlobalPerHour: 1,
		Deny: []string{"bad.example"}})
	a, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "alice", "tok1"), true)
	if err != nil {
		t.Fatal(err)
	}
	// Precondition: this account would fail creation on bot, age and
	// rate grounds at once.
	bot := id("mi2.example", "2", "botty", "tok2")
	bot.Bot = true
	bot.CreatedAt = time.Now()
	if _, err := e.svc.Login(ctx, target("mi2.example"), "miauth", bot, true); err == nil {
		t.Fatal("precondition: bot young account created a person")
	}
	if err := e.svc.Link(ctx, a.Sub, target("mi2.example"), "miauth", bot); err != nil {
		t.Errorf("linking bot young account refused: %v", err)
	}
	// The deny list still applies to linking.
	if err := e.svc.Link(ctx, a.Sub, target("bad.example"), "miauth", id("bad.example", "3", "x", "tok3")); err == nil {
		t.Error("link from denied host accepted")
	}
}

// The register confirmation (spec 5): a login that would create a
// person, without creation allowed, creates nothing and consumes
// neither a creation-rate slot nor an admin approval; refusals that
// can be decided before the prompt still refuse before it.
func TestLoginNeedsConfirmConsumesNothing(t *testing.T) {
	e := newEnv(t, gate.Config{RejectBots: true, PerHostPerDay: 1})
	// Two prompts in a row both pass the peek: the single daily slot
	// is not spent by asking.
	for i := 0; i < 2; i++ {
		res, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "1", "a", "t1"), false)
		if err != nil || !res.NeedsConfirm {
			t.Fatalf("prompt %d: %+v %v", i, res, err)
		}
	}
	if acct, _ := e.st.GetAccount(ctx, "h.example", "1", false); acct != nil {
		t.Fatalf("person created before confirmation: %+v", acct)
	}
	// Confirming creates, spending the slot; the next new person on
	// the host is refused by the rate gate before any prompt.
	if _, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "1", "a", "t1"), true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "2", "b", "t2"), false); err == nil {
		t.Fatal("rate-full host still prompted instead of refusing")
	}
	// A bot is refused before the prompt, not after it.
	bot := id("other.example", "9", "bot", "t")
	bot.Bot = true
	if _, err := e.svc.Login(ctx, target("other.example"), "miauth", bot, false); err == nil {
		t.Fatal("bot prompted instead of being refused")
	}
	// An existing person's login never needs confirmation.
	res, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "1", "a", "t1b"), false)
	if err != nil || res.NeedsConfirm || res.Sub == "" {
		t.Fatalf("existing login: %+v %v", res, err)
	}
}

func TestLoginNeedsConfirmKeepsAdminApproval(t *testing.T) {
	e := newEnv(t, gate.Config{})
	if err := e.st.HoldHost(ctx, "h.example", "test"); err != nil {
		t.Fatal(err)
	}
	// Held and unapproved: refused before the prompt.
	if _, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "1", "a", "t1"), false); err == nil {
		t.Fatal("held host prompted instead of refusing")
	}
	if err := e.st.ApproveHost(ctx, "h.example"); err != nil {
		t.Fatal(err)
	}
	// Approved: prompt shows, approval not yet consumed.
	res, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "1", "a", "t1"), false)
	if err != nil || !res.NeedsConfirm {
		t.Fatalf("approved prompt: %+v %v", res, err)
	}
	if _, approved, _ := e.st.HoldInfo(ctx, "h.example"); !approved {
		t.Fatal("prompt consumed the admin approval")
	}
	if _, err := e.svc.Login(ctx, target("h.example"), "miauth", id("h.example", "1", "a", "t1"), true); err != nil {
		t.Fatal(err)
	}
}
