package account

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/gate"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/identity"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/matrixadmin"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/oidc"
)

// Linking an existing Matrix account records its localpart exactly
// and its full ID, and the sub is the stateless formula for the
// proven account, so the associate approval and the login agree.
func TestRegisterMatrixCreatesPersonForExistingAccount(t *testing.T) {
	e := newEnv(t, gate.Config{RejectBots: true, MinAgeDays: 7})
	var associated string
	res, err := e.svc.RegisterMatrix(ctx, target("mi.example"), "miauth",
		id("mi.example", "1", "okin", "tok1"), "@existing:fediu.casa",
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
	if p.MatrixUserID != "@existing:fediu.casa" || p.Localpart != "existing" {
		t.Errorf("person %+v", p)
	}
	// The next ordinary login finds the same person.
	res2, err := e.svc.Login(ctx, target("mi.example"), "miauth",
		id("mi.example", "1", "okin", "tok2"), false)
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
		id("mi.example", "1", "okin", "tok1"), "@existing:fediu.casa",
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
		id("mi.example", "1", "okin", "tok1"), "@existing:fediu.casa",
		func(string) error {
			called = true
			return fmt.Errorf("%w: @existing:fediu.casa already has 1 committed OAuth session(s)",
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

// A Matrix account already held — by recorded ID or by localpart —
// is refused before any associate is sent, never overwritten.
func TestRegisterMatrixConflictRefusedBeforeAssociate(t *testing.T) {
	e := newEnv(t, gate.Config{})
	if _, err := e.svc.RegisterMatrix(ctx, target("mi.example"), "miauth",
		id("mi.example", "1", "okin", "tok1"), "@existing:fediu.casa",
		func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	sent := false
	_, err := e.svc.RegisterMatrix(ctx, target("m.example"), "mastodon",
		id("m.example", "2", "other", "tok2"), "@existing:fediu.casa",
		func(string) error { sent = true; return nil })
	if err == nil {
		t.Fatal("second link to the same Matrix account succeeded")
	}
	if sent {
		t.Error("associate sent despite the conflict")
	}
	// Same localpart under a different recorded ID is also held.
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
