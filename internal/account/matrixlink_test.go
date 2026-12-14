package account

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/okinjp/fedimtx-bridge/internal/gate"
	"github.com/okinjp/fedimtx-bridge/internal/identity"
	"github.com/okinjp/fedimtx-bridge/internal/matrixadmin"
	"github.com/okinjp/fedimtx-bridge/internal/oidc"
)

// Linking an existing Matrix account records its localpart exactly
// and its full ID, and the sub is the stateless formula for the
// proven account, so the associate approval and the login agree.
func TestRegisterMatrixCreatesPersonForExistingAccount(t *testing.T) {
	e := newEnv(t, gate.Config{RejectBots: true, MinAgeDays: 7})
	var associated string
	res, err := e.svc.RegisterMatrix(ctx, target("mi.example"), "miauth",
		id("mi.example", "1", "alice", "tok1"), "@existing:example.org",
		func(sub string) error { associated = sub; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if want := identity.Sub(e.subKey, "mi.example", "1"); res.Sub != want || associated != want {
		t.Errorf("sub %q associated %q, want %q", res.Sub, associated, want)
	}
	if res.Localpart != "existing" {
		t.Errorf("localpart %q, want the Matrix account's own", res.Localpart)
	}
	p, err := e.st.GetPerson(ctx, res.Sub)
	if err != nil || p == nil {
		t.Fatalf("person %v %v", p, err)
	}
	if p.MatrixUserID != "@existing:example.org" || p.Localpart != "existing" {
		t.Errorf("person %+v", p)
	}
	// The next ordinary login finds the same person.
	res2, err := e.svc.Login(ctx, target("mi.example"), "miauth",
		id("mi.example", "1", "alice", "tok2"), false)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Sub != res.Sub || res2.Localpart != "existing" {
		t.Errorf("re-login %+v", res2)
	}
}

// A failed associate records nothing: no person, no account, so the
// attempt can simply be retried.
func TestRegisterMatrixAssociateFailureLeavesNothing(t *testing.T) {
	e := newEnv(t, gate.Config{})
	_, err := e.svc.RegisterMatrix(ctx, target("mi.example"), "miauth",
		id("mi.example", "1", "alice", "tok1"), "@existing:example.org",
		func(string) error { return errors.New("admin room unreachable") })
	if err == nil {
		t.Fatal("register succeeded despite failed associate")
	}
	if p, _ := e.st.GetPerson(ctx, identity.Sub(e.subKey, "mi.example", "1")); p != nil {
		t.Errorf("person left behind: %+v", p)
	}
	if a, _ := e.st.GetAccount(ctx, "mi.example", "1", false); a != nil {
		t.Errorf("account left behind: %+v", a)
	}
}

// The lab case (2026-12-13): the homeserver refuses the associate
// because the account already has a committed OAuth session. The
// refusal reaches the person as its own message and records
// nothing — proceeding would land the login on a new Matrix
// account while the bridge believed it linked the existing one.
func TestRegisterMatrixAssociateRefusalLeavesNothing(t *testing.T) {
	e := newEnv(t, gate.Config{})
	sub := identity.Sub(e.subKey, "mi.example", "1")
	if p, _ := e.st.GetPerson(ctx, sub); p != nil {
		t.Fatalf("precondition: person already exists: %+v", p)
	}
	called := false
	_, err := e.svc.RegisterMatrix(ctx, target("mi.example"), "miauth",
		id("mi.example", "1", "alice", "tok1"), "@existing:example.org",
		func(string) error {
			called = true
			return fmt.Errorf("%w: @existing:example.org already has 1 committed OAuth session(s)",
				matrixadmin.ErrCommandRefused)
		})
	if !called {
		t.Fatal("precondition: associate was not attempted")
	}
	var ue *oidc.UserError
	if !errors.As(err, &ue) || !strings.Contains(ue.Msg, "既に別の連携") {
		t.Fatalf("err %v, want the already-linked user message", err)
	}
	if p, _ := e.st.GetPerson(ctx, sub); p != nil {
		t.Errorf("person left behind: %+v", p)
	}
	if a, _ := e.st.GetAccount(ctx, "mi.example", "1", false); a != nil {
		t.Errorf("account left behind: %+v", a)
	}
}

// A Matrix account that already has a Fediverse side accepts
// another proven account when its password is proven: the new
// account joins the same person, no associate is sent (the
// downstream link for that person's sub already exists), and the
// login returns that person's sub and localpart.
func TestRegisterMatrixAddsToAlreadyLinkedAccount(t *testing.T) {
	e := newEnv(t, gate.Config{})
	first, err := e.svc.RegisterMatrix(ctx, target("mi.example"), "miauth",
		id("mi.example", "1", "alice", "tok1"), "@existing:example.org",
		func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if a, _ := e.st.GetAccount(ctx, "m.example", "2", false); a != nil {
		t.Fatalf("precondition: second account already linked: %+v", a)
	}
	sent := false
	res, err := e.svc.RegisterMatrix(ctx, target("m.example"), "mastodon",
		id("m.example", "2", "other", "tok2"), "@existing:example.org",
		func(string) error { sent = true; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if sent {
		t.Error("associate sent for an already-linked Matrix account")
	}
	if res.Sub != first.Sub || res.Localpart != "existing" {
		t.Errorf("result %+v, want first person's sub and localpart", res)
	}
	a, err := e.st.GetAccount(ctx, "m.example", "2", false)
	if err != nil || a == nil || a.PersonSub != first.Sub {
		t.Errorf("second account %+v %v, want linked to first person", a, err)
	}
	// The next ordinary login with the added account lands on the
	// same person.
	res2, err := e.svc.Login(ctx, target("m.example"), "mastodon",
		id("m.example", "2", "other", "tok3"), false)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Sub != first.Sub || res2.Localpart != "existing" {
		t.Errorf("re-login %+v", res2)
	}
}

// The same holds for a bridge-created Matrix account, which has no
// recorded Matrix user ID: its localpart is the identity, and
// proving that account's password adds the new account to its
// person instead of erroring.
func TestRegisterMatrixAddsToBridgeCreatedAccount(t *testing.T) {
	e := newEnv(t, gate.Config{})
	first, err := e.svc.Login(ctx, target("mi.example"), "miauth",
		id("mi.example", "1", "alice", "tok1"), true)
	if err != nil {
		t.Fatal(err)
	}
	if first.Localpart != "alice=mi.example" {
		t.Fatalf("precondition: localpart %q", first.Localpart)
	}
	sent := false
	res, err := e.svc.RegisterMatrix(ctx, target("m.example"), "mastodon",
		id("m.example", "2", "other", "tok2"), "@alice=mi.example:example.org",
		func(string) error { sent = true; return nil })
	if err != nil {
		t.Fatal(err)
	}
	if sent {
		t.Error("associate sent for a bridge-created Matrix account")
	}
	if res.Sub != first.Sub || res.Localpart != first.Localpart {
		t.Errorf("result %+v, want first person", res)
	}
	a, err := e.st.GetAccount(ctx, "m.example", "2", false)
	if err != nil || a == nil || a.PersonSub != first.Sub {
		t.Errorf("second account %+v %v, want linked to first person", a, err)
	}
}

// A localpart match whose recorded Matrix user ID points at a
// different account is contradictory, not the same account: it is
// refused before any associate is sent and nothing is linked.
func TestRegisterMatrixContradictoryRecordRefused(t *testing.T) {
	e := newEnv(t, gate.Config{})
	first, err := e.svc.RegisterMatrix(ctx, target("mi.example"), "miauth",
		id("mi.example", "1", "alice", "tok1"), "@existing:example.org",
		func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetMatrixUserID(ctx, first.Sub, "@other:example.org"); err != nil {
		t.Fatal(err)
	}
	sent := false
	_, err = e.svc.RegisterMatrix(ctx, target("m.example"), "mastodon",
		id("m.example", "2", "other", "tok2"), "@existing:example.org",
		func(string) error { sent = true; return nil })
	if err == nil {
		t.Fatal("link over a contradictory record succeeded")
	}
	if sent {
		t.Error("associate sent despite the contradiction")
	}
	if a, _ := e.st.GetAccount(ctx, "m.example", "2", false); a != nil {
		t.Errorf("account linked despite the contradiction: %+v", a)
	}
	// Same localpart on another server is likewise not this person.
	_, err = e.svc.RegisterMatrix(ctx, target("m.example"), "mastodon",
		id("m.example", "3", "third", "tok3"), "@existing:other.example",
		func(string) error { sent = true; return nil })
	if err == nil {
		t.Fatal("link over a held localpart succeeded")
	}
	if sent {
		t.Error("associate sent despite the localpart conflict")
	}
}

// The unlink cooldown follows the holder: re-joining the person the
// account was unlinked from is exempt even through the Matrix
// password route, while joining a different already-linked Matrix
// account during the cooldown is refused.
func TestRegisterMatrixCooldownFollowsHolder(t *testing.T) {
	e := newEnv(t, gate.Config{})
	now := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	e.st.WithClock(func() time.Time { return now })
	e.svc.Now = func() time.Time { return now }
	e.svc.UnlinkCooldown = 7 * 24 * time.Hour

	a, err := e.svc.RegisterMatrix(ctx, target("mi.example"), "miauth",
		id("mi.example", "1", "alice", "tok1"), "@existing:example.org",
		func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Link(ctx, a.Sub, target("mi2.example"), "miauth",
		id("mi2.example", "2", "alice", "tok2")); err != nil {
		t.Fatal(err)
	}
	b, err := e.svc.RegisterMatrix(ctx, target("m.example"), "mastodon",
		id("m.example", "9", "other", "tok9"), "@other:example.org",
		func(string) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if b.Sub == a.Sub {
		t.Fatal("precondition: persons share a sub")
	}
	if err := e.svc.Unlink(ctx, a.Sub, "mi2.example", "2"); err != nil {
		t.Fatal(err)
	}
	tomb, err := e.st.GetUnlinked(ctx, identity.UnlinkedHash(e.subKey, "mi2.example", "2"))
	if err != nil || tomb == nil || tomb.FormerSub != a.Sub {
		t.Fatalf("precondition: cooldown tombstone %+v %v", tomb, err)
	}
	// A different person's Matrix account: refused during cooldown.
	if _, err := e.svc.RegisterMatrix(ctx, target("mi2.example"), "miauth",
		id("mi2.example", "2", "alice", "tokX"), "@other:example.org",
		func(string) error { return nil }); err == nil {
		t.Error("joining a different person accepted during cooldown")
	}
	if acct, _ := e.st.GetAccount(ctx, "mi2.example", "2", false); acct != nil {
		t.Fatalf("account linked despite cooldown: %+v", acct)
	}
	// The former person's Matrix account: exempt, rejoins at once.
	res, err := e.svc.RegisterMatrix(ctx, target("mi2.example"), "miauth",
		id("mi2.example", "2", "alice", "tok2b"), "@existing:example.org",
		func(string) error { return errors.New("associate must not be sent") })
	if err != nil {
		t.Fatal(err)
	}
	if res.Sub != a.Sub {
		t.Errorf("sub %q, want former person %q", res.Sub, a.Sub)
	}
}
