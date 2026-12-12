package account

import (
	"context"
	"errors"
	"testing"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/gate"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/matrixadmin"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/store"
)

// fakeDownstream records on_dead calls.
type fakeDownstream struct {
	locks   []bool // SetLocked arguments in order
	users   []string
	logouts int
	admins  map[string]bool
	fail    error // returned by the next call, once
	notFnd  bool  // every call answers 404
}

func (f *fakeDownstream) SetLocked(_ context.Context, userID string, locked bool) error {
	if f.fail != nil {
		err := f.fail
		f.fail = nil
		return err
	}
	if f.notFnd {
		return &matrixadmin.StatusError{Status: 404, Code: "M_NOT_FOUND"}
	}
	f.locks = append(f.locks, locked)
	f.users = append(f.users, userID)
	return nil
}

func (f *fakeDownstream) IsAdmin(_ context.Context, userID string) (bool, bool, error) {
	return f.admins[userID], true, nil
}

func (f *fakeDownstream) LogoutAll(_ context.Context, userID string) (int, error) {
	if f.fail != nil {
		err := f.fail
		f.fail = nil
		return 0, err
	}
	if f.notFnd {
		return 0, &matrixadmin.StatusError{Status: 404, Code: "M_NOT_FOUND"}
	}
	f.logouts++
	f.users = append(f.users, userID)
	return 2, nil
}

func (e *env) withMatrix(policy OnDeadPolicy) *fakeDownstream {
	f := &fakeDownstream{admins: map[string]bool{}}
	e.svc.OnDead = policy
	e.svc.Matrix = f
	e.svc.MatrixServerName = "fediu.casa"
	return f
}

// kill records a death verdict the way liveness does, then recomputes.
func (e *env) kill(t *testing.T, sub, host, uid, reason string) {
	t.Helper()
	if _, err := e.st.ApplyCheck(ctx, host, uid,
		store.CheckResult{Outcome: "dead", DeadReason: reason}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RecomputeState(ctx, sub); err != nil {
		t.Fatal(err)
	}
}

func (e *env) revive(t *testing.T, sub, host, uid string) {
	t.Helper()
	if _, err := e.st.ApplyCheck(ctx, host, uid,
		store.CheckResult{Outcome: "alive"}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RecomputeState(ctx, sub); err != nil {
		t.Fatal(err)
	}
}

func TestOnDeadNoneTouchesNothing(t *testing.T) {
	e := newEnv(t, gate.Config{})
	f := e.withMatrix(OnDeadPolicy{}) // all none, the default
	res, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "okin", "tok"), true)
	if err != nil {
		t.Fatal(err)
	}
	e.kill(t, res.Sub, "mi.example", "1", "suspended")
	if len(f.locks) != 0 || f.logouts != 0 {
		t.Errorf("none touched the Matrix side: locks=%v logouts=%d", f.locks, f.logouts)
	}
	p, _ := e.st.GetPerson(ctx, res.Sub)
	if p.State != "dead" {
		t.Errorf("state %q", p.State)
	}
}

func TestOnDeadLockAndAutoUnlock(t *testing.T) {
	e := newEnv(t, gate.Config{})
	f := e.withMatrix(OnDeadPolicy{Suspended: "lock"})
	res, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "okin", "tok"), true)
	if err != nil {
		t.Fatal(err)
	}
	e.kill(t, res.Sub, "mi.example", "1", "suspended")
	if len(f.locks) != 1 || !f.locks[0] || f.users[0] != "@okin=mi.example:fediu.casa" {
		t.Fatalf("locks=%v users=%v", f.locks, f.users)
	}
	// Recomputing again while still dead does not lock twice.
	if err := e.svc.RecomputeState(ctx, res.Sub); err != nil {
		t.Fatal(err)
	}
	if len(f.locks) != 1 {
		t.Errorf("locked twice: %v", f.locks)
	}
	// Revival unlocks automatically.
	e.revive(t, res.Sub, "mi.example", "1")
	if len(f.locks) != 2 || f.locks[1] {
		t.Errorf("no auto-unlock: %v", f.locks)
	}
	p, _ := e.st.GetPerson(ctx, res.Sub)
	if p.MatrixLocked || p.State != "active" {
		t.Errorf("person %+v", p)
	}
}

func TestOnDeadLogoutOncePerDeath(t *testing.T) {
	e := newEnv(t, gate.Config{})
	f := e.withMatrix(OnDeadPolicy{Deleted: "logout"})
	res, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "okin", "tok"), true)
	if err != nil {
		t.Fatal(err)
	}
	e.kill(t, res.Sub, "mi.example", "1", "deleted")
	if f.logouts != 1 || len(f.locks) != 0 {
		t.Fatalf("logouts=%d locks=%v", f.logouts, f.locks)
	}
	if err := e.svc.RecomputeState(ctx, res.Sub); err != nil {
		t.Fatal(err)
	}
	if f.logouts != 1 {
		t.Errorf("logout repeated for one death: %d", f.logouts)
	}
	// A second death after a revival logs out again.
	e.revive(t, res.Sub, "mi.example", "1")
	e.kill(t, res.Sub, "mi.example", "1", "memorial") // counts as deleted
	if f.logouts != 2 {
		t.Errorf("second death did not log out: %d", f.logouts)
	}
}

func TestOnDeadStrongestActionAndLivingAccount(t *testing.T) {
	e := newEnv(t, gate.Config{})
	f := e.withMatrix(OnDeadPolicy{Suspended: "lock", Deleted: "logout"})
	res, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "okin", "tok"), true)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Link(ctx, res.Sub, target("m.example"), "mastodon", id("m.example", "9", "okin", "tok9")); err != nil {
		t.Fatal(err)
	}
	// One account dead, the other alive: still a valid person, no action.
	e.kill(t, res.Sub, "mi.example", "1", "suspended")
	if len(f.locks) != 0 || f.logouts != 0 {
		t.Errorf("acted while a living account remains: locks=%v logouts=%d", f.locks, f.logouts)
	}
	// Both dead: lock (suspended) beats logout (deleted).
	e.kill(t, res.Sub, "m.example", "9", "deleted")
	if len(f.locks) != 1 || !f.locks[0] || f.logouts != 0 {
		t.Errorf("locks=%v logouts=%d", f.locks, f.logouts)
	}
}

func TestOnDeadNeverLocksAdminOrProtected(t *testing.T) {
	e := newEnv(t, gate.Config{})
	f := e.withMatrix(OnDeadPolicy{Suspended: "lock", Deleted: "logout"})
	f.admins["@okin=mi.example:fediu.casa"] = true
	res, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "okin", "tok"), true)
	if err != nil {
		t.Fatal(err)
	}
	e.kill(t, res.Sub, "mi.example", "1", "suspended")
	if len(f.locks) != 0 {
		t.Errorf("locked a server admin: %v", f.locks)
	}
	// Same for the protect list, with logout.
	e2 := newEnv(t, gate.Config{})
	f2 := e2.withMatrix(OnDeadPolicy{Deleted: "logout"})
	e2.svc.MatrixProtect = []string{"@okin=mi.example:fediu.casa"}
	res2, err := e2.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "okin", "tok"), true)
	if err != nil {
		t.Fatal(err)
	}
	e2.kill(t, res2.Sub, "mi.example", "1", "deleted")
	if f2.logouts != 0 {
		t.Errorf("logged out a protected account")
	}
}

func TestOnDeadFailureRetriesAndNotFoundSettles(t *testing.T) {
	e := newEnv(t, gate.Config{})
	f := e.withMatrix(OnDeadPolicy{Suspended: "lock"})
	res, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "okin", "tok"), true)
	if err != nil {
		t.Fatal(err)
	}
	f.fail = errors.New("matrix down")
	if _, err := e.st.ApplyCheck(ctx, "mi.example", "1",
		store.CheckResult{Outcome: "dead", DeadReason: "suspended"}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RecomputeState(ctx, res.Sub); err == nil {
		t.Fatal("lock failure swallowed")
	}
	p, _ := e.st.GetPerson(ctx, res.Sub)
	if p.MatrixLocked {
		t.Error("recorded locked although the call failed")
	}
	// The next recompute retries and succeeds.
	if err := e.svc.RecomputeState(ctx, res.Sub); err != nil {
		t.Fatal(err)
	}
	if len(f.locks) != 1 || !f.locks[0] {
		t.Errorf("retry did not lock: %v", f.locks)
	}

	// A Matrix account that does not exist settles instead of retrying
	// forever, and revival clears the record.
	e2 := newEnv(t, gate.Config{})
	f2 := e2.withMatrix(OnDeadPolicy{Suspended: "lock"})
	f2.notFnd = true
	res2, err := e2.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "okin", "tok"), true)
	if err != nil {
		t.Fatal(err)
	}
	e2.kill(t, res2.Sub, "mi.example", "1", "suspended")
	p2, _ := e2.st.GetPerson(ctx, res2.Sub)
	if !p2.MatrixLocked {
		t.Error("404 lock not recorded as settled")
	}
	e2.revive(t, res2.Sub, "mi.example", "1")
	p2, _ = e2.st.GetPerson(ctx, res2.Sub)
	if p2.MatrixLocked {
		t.Error("404 unlock did not clear the record")
	}
}

func TestOnDeadRecordedMatrixUserAndWithdrawUnlocks(t *testing.T) {
	e := newEnv(t, gate.Config{})
	f := e.withMatrix(OnDeadPolicy{Suspended: "lock"})
	res, err := e.svc.Login(ctx, target("mi.example"), "miauth", id("mi.example", "1", "okin", "tok"), true)
	if err != nil {
		t.Fatal(err)
	}
	// An existing Matrix account linked by associate is the target.
	if err := e.st.SetMatrixUserID(ctx, res.Sub, "@existing:fediu.casa"); err != nil {
		t.Fatal(err)
	}
	e.kill(t, res.Sub, "mi.example", "1", "suspended")
	if len(f.users) != 1 || f.users[0] != "@existing:fediu.casa" {
		t.Fatalf("users %v", f.users)
	}
	// Withdrawal takes the bridge's own lock off.
	if err := e.svc.Withdraw(ctx, res.Sub); err != nil {
		t.Fatal(err)
	}
	if len(f.locks) != 2 || f.locks[1] {
		t.Errorf("withdraw did not unlock: %v", f.locks)
	}
}
