package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/okinjp/fedimtx-bridge/internal/identity"
)

var ctx = context.Background()

func testStore(t *testing.T) *Store {
	t.Helper()
	key := make([]byte, 32)
	key[0] = 7
	s, err := OpenSQLite(ctx, filepath.Join(t.TempDir(), "bridge.db"), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func acct(host, id, user, token string) Account {
	return Account{
		Host: host, ID: id, Acct: user + "@" + host, Username: user,
		Software: "misskey", Method: "miauth", Token: token,
		Profile: identity.Identity{Software: "misskey", Host: host, ID: id, Username: user},
	}
}

func TestCreateAndReadBack(t *testing.T) {
	s := testStore(t)
	p := Person{Sub: "sub1", Localpart: "alice=mi.example"}
	if _, err := s.CreatePerson(ctx, p, acct("mi.example", "1", "alice", "tok-secret")); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetPerson(ctx, "sub1")
	if err != nil || got == nil || got.Localpart != "alice=mi.example" || got.PrimaryID != "1" || got.State != "active" {
		t.Fatalf("person: %+v %v", got, err)
	}
	a, err := s.GetAccount(ctx, "mi.example", "1", false)
	if err != nil || a == nil || a.Token != "" {
		t.Fatalf("account without token: %+v %v", a, err)
	}
	a, err = s.GetAccount(ctx, "mi.example", "1", true)
	if err != nil || a.Token != "tok-secret" {
		t.Fatalf("account with token: %+v %v", a, err)
	}
	// The token is not in the database file in the clear.
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(mustPath(t, s)), "bridge.db"))
	if err == nil && strings.Contains(string(raw), "tok-secret") {
		t.Error("token stored in the clear")
	}
}

func mustPath(t *testing.T, s *Store) string {
	t.Helper()
	// The test database lives in a temp dir; find it through PRAGMA.
	var seq int
	var name, file string
	if err := s.db.QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &file); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestBundleRules(t *testing.T) {
	s := testStore(t)
	if _, err := s.CreatePerson(ctx, Person{Sub: "s1", Localpart: "a=h1"}, acct("h1", "1", "a", "t1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreatePerson(ctx, Person{Sub: "s2", Localpart: "b=h2"}, acct("h2", "2", "b", "t2")); err != nil {
		t.Fatal(err)
	}
	// One upstream account belongs to one person.
	if _, err := s.LinkAccount(ctx, "s2", acct("h1", "1", "a", "tx")); !errors.Is(err, ErrAccountTaken) {
		t.Errorf("link taken account: %v", err)
	}
	// Same acct, different internal ID: a different person (spec 4).
	if _, err := s.LinkAccount(ctx, "s2", acct("h1", "99", "a", "tx")); !errors.Is(err, ErrAcctConflict) {
		t.Errorf("acct conflict: %v", err)
	}
	if _, err := s.CreatePerson(ctx, Person{Sub: "s3", Localpart: "a=h1"}, acct("h1", "99", "a", "tx")); !errors.Is(err, ErrAcctConflict) {
		t.Errorf("create with acct conflict: %v", err)
	}
	// Link a second account, move primary, localpart stays.
	if _, err := s.LinkAccount(ctx, "s1", acct("h3", "3", "a3", "t3")); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPrimary(ctx, "s1", "h3", "3"); err != nil {
		t.Fatal(err)
	}
	p, _ := s.GetPerson(ctx, "s1")
	if p.PrimaryHost != "h3" || p.Localpart != "a=h1" {
		t.Errorf("primary/localpart: %+v", p)
	}
	if err := s.SetPrimary(ctx, "s1", "h2", "2"); !errors.Is(err, ErrNotFound) {
		t.Errorf("set primary to someone else's account: %v", err)
	}
	// Unlink primary: oldest remaining takes over.
	if err := s.Unlink(ctx, "s1", "h3", "3", ""); err != nil {
		t.Fatal(err)
	}
	p, _ = s.GetPerson(ctx, "s1")
	if p.PrimaryHost != "h1" {
		t.Errorf("primary after unlink: %+v", p)
	}
	// The last account cannot be unlinked.
	if err := s.Unlink(ctx, "s1", "h1", "1", ""); !errors.Is(err, ErrLastAccount) {
		t.Errorf("unlink last: %v", err)
	}
	if err := s.Unlink(ctx, "s1", "h2", "2", ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("unlink not mine: %v", err)
	}
}

func TestRefreshLoginRotatesToken(t *testing.T) {
	s := testStore(t)
	if _, err := s.CreatePerson(ctx, Person{Sub: "s1", Localpart: "a=h"}, acct("h", "1", "a", "old")); err != nil {
		t.Fatal(err)
	}
	// Mark dead, then a login clears it and hands back the old token.
	if _, err := s.ApplyCheck(ctx, "h", "1", CheckResult{Outcome: "dead", DeadReason: "suspended"}); err != nil {
		t.Fatal(err)
	}
	old, err := s.RefreshLogin(ctx, acct("h", "1", "a", "new"))
	if err != nil || old != "old" {
		t.Fatalf("refresh: old=%q err=%v", old, err)
	}
	a, _ := s.GetAccount(ctx, "h", "1", true)
	if a.Token != "new" || a.DeadReason != "" || a.FailCount != 0 {
		t.Errorf("after refresh: %+v", a)
	}
}

func TestHeldHostsAndAppsAndAudit(t *testing.T) {
	s := testStore(t)
	if held, _ := s.IsHeld(ctx, "spam.example"); held {
		t.Error("held before hold")
	}
	if err := s.HoldHost(ctx, "spam.example", "rate"); err != nil {
		t.Fatal(err)
	}
	if held, _ := s.IsHeld(ctx, "spam.example"); !held {
		t.Error("not held")
	}
	if err := s.ApproveHost(ctx, "spam.example"); err != nil {
		t.Fatal(err)
	}
	if held, _ := s.IsHeld(ctx, "spam.example"); held {
		t.Error("held after approval")
	}
	if err := s.HoldHost(ctx, "spam.example", "again"); err != nil {
		t.Fatal(err)
	}
	if held, _ := s.IsHeld(ctx, "spam.example"); !held {
		t.Error("re-hold after approval did not hold")
	}
	if err := s.ApproveHost(ctx, "never.example"); !errors.Is(err, ErrNotFound) {
		t.Errorf("approve unknown: %v", err)
	}

	if err := s.PutMastodonApp(ctx, MastodonApp{Host: "https://m.example", ClientID: "id", ClientSecret: "sec", Scope: "profile"}); err != nil {
		t.Fatal(err)
	}
	app, err := s.GetMastodonApp(ctx, "https://m.example")
	if err != nil || app == nil || app.ClientID != "id" || app.Scope != "profile" {
		t.Fatalf("app: %+v %v", app, err)
	}
	if err := s.DeleteMastodonApp(ctx, "https://m.example"); err != nil {
		t.Fatal(err)
	}
	if app, _ := s.GetMastodonApp(ctx, "https://m.example"); app != nil {
		t.Error("app after delete")
	}

	if err := s.Audit(ctx, "login", "s1", "a@h", ""); err != nil {
		t.Fatal(err)
	}
	if err := s.PruneAudit(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM audit_log`).Scan(&n); err != nil || n != 0 {
		t.Errorf("audit rows after prune: %d %v", n, err)
	}
}

func TestClaimDueAndApplyCheck(t *testing.T) {
	s := testStore(t)
	now := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	s.WithClock(func() time.Time { return now })
	if _, err := s.CreatePerson(ctx, Person{Sub: "s1", Localpart: "a=h"}, acct("h", "1", "a", "tok")); err != nil {
		t.Fatal(err)
	}
	// Fresh login: not due.
	due, err := s.ClaimDue(ctx, now.Add(-24*time.Hour), 0, 10, time.Minute)
	if err != nil || len(due) != 0 {
		t.Fatalf("due too early: %v %v", due, err)
	}
	now = now.Add(25 * time.Hour)
	due, err = s.ClaimDue(ctx, now.Add(-24*time.Hour), 0, 10, time.Minute)
	if err != nil || len(due) != 1 || due[0].Token != "tok" {
		t.Fatalf("due: %+v %v", due, err)
	}
	// Claimed: a second claim gets nothing.
	due, err = s.ClaimDue(ctx, now.Add(-24*time.Hour), 0, 10, time.Minute)
	if err != nil || len(due) != 0 {
		t.Fatalf("double claim: %v %v", due, err)
	}
	// Host unreachable: held, grace starts, not dead yet.
	a, err := s.ApplyCheck(ctx, "h", "1", CheckResult{Outcome: "held", HostGone: true, GracePeriod: 30 * 24 * time.Hour})
	if err != nil || a.DeadReason != "" || a.GraceSince.IsZero() || a.FailCount != 1 {
		t.Fatalf("held: %+v %v", a, err)
	}
	// Past grace: host_gone.
	now = now.Add(31 * 24 * time.Hour)
	a, err = s.ApplyCheck(ctx, "h", "1", CheckResult{Outcome: "held", HostGone: true, GracePeriod: 30 * 24 * time.Hour})
	if err != nil || a.DeadReason != "host_gone" {
		t.Fatalf("host_gone: %+v %v", a, err)
	}
	// Alive again clears everything.
	prof := identity.Identity{Software: "misskey", Host: "h", ID: "1", Username: "a", Name: "A"}
	a, err = s.ApplyCheck(ctx, "h", "1", CheckResult{Outcome: "alive", Profile: &prof})
	if err != nil || a.DeadReason != "" || !a.GraceSince.IsZero() || a.Profile.Name != "A" {
		t.Fatalf("alive: %+v %v", a, err)
	}
}

func TestDeletePersonReturnsTokens(t *testing.T) {
	s := testStore(t)
	if _, err := s.CreatePerson(ctx, Person{Sub: "s1", Localpart: "a=h"}, acct("h", "1", "a", "t1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LinkAccount(ctx, "s1", acct("h2", "2", "a", "t2")); err != nil {
		t.Fatal(err)
	}
	accts, err := s.DeletePerson(ctx, "s1")
	if err != nil || len(accts) != 2 || accts[0].Token == "" {
		t.Fatalf("delete: %+v %v", accts, err)
	}
	if p, _ := s.GetPerson(ctx, "s1"); p != nil {
		t.Error("person remains")
	}
	if _, err := s.DeletePerson(ctx, "s1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete again: %v", err)
	}
}

// TestPostgres runs the same store against a real PostgreSQL when
// FEDIMTX_TEST_PG_DSN is set (see the harness notes in the commit).
func TestPostgres(t *testing.T) {
	dsn := os.Getenv("FEDIMTX_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("FEDIMTX_TEST_PG_DSN not set")
	}
	key := make([]byte, 32)
	key[0] = 7
	s, err := OpenPostgres(ctx, dsn, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, tbl := range []string{"upstream_accounts", "persons", "person_tombstones", "unlinked_accounts", "mastodon_apps", "held_hosts", "audit_log"} {
		if _, err := s.db.Exec(`DELETE FROM ` + tbl); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreatePerson(ctx, Person{Sub: "s1", Localpart: "a=h"}, acct("h", "1", "a", "tok")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LinkAccount(ctx, "s1", acct("h2", "2", "a", "tok2")); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPrimary(ctx, "s1", "h2", "2"); err != nil {
		t.Fatal(err)
	}
	if err := s.HoldHost(ctx, "spam.example", "rate"); err != nil {
		t.Fatal(err)
	}
	if err := s.ApproveHost(ctx, "spam.example"); err != nil {
		t.Fatal(err)
	}
	if err := s.PutMastodonApp(ctx, MastodonApp{Host: "https://m.example", ClientID: "id", ClientSecret: "sec"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Audit(ctx, "login", "s1", "a@h", ""); err != nil {
		t.Fatal(err)
	}
	due, err := s.ClaimDue(ctx, time.Now().Add(time.Hour), 0, 10, time.Minute)
	if err != nil || len(due) != 2 {
		t.Fatalf("claim due: %v %v", due, err)
	}
	if _, err := s.ApplyCheck(ctx, "h", "1", CheckResult{Outcome: "dead", DeadReason: "deleted"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlink(ctx, "s1", "h2", "2", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeletePerson(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	// Localpart collision suffix and acct case folding hold on postgres too.
	lp, err := s.CreatePerson(ctx, Person{Sub: "p1", Localpart: "a_b=h"}, acct("h", "1", "Alice", "t1"))
	if err != nil || lp != "a_b=h" {
		t.Fatalf("pg first: %q %v", lp, err)
	}
	lp, err = s.CreatePerson(ctx, Person{Sub: "p2", Localpart: "a_b=h"}, acct("h", "2", "a_b", "t2"))
	if err != nil || lp != "a_b=h-2" {
		t.Fatalf("pg collision: %q %v", lp, err)
	}
	if _, err := s.CreatePerson(ctx, Person{Sub: "p3", Localpart: "z=h"},
		acct("h", "99", "alice", "tx")); !errors.Is(err, ErrAcctConflict) {
		t.Errorf("pg case-variant acct: %v", err)
	}
	// Reopen: migration is idempotent.
	s2, err := OpenPostgres(ctx, dsn, key)
	if err != nil {
		t.Fatal(err)
	}
	s2.Close()
}

func TestMatrixStateAndFoldLookup(t *testing.T) {
	s := testStore(t)
	if _, err := s.CreatePerson(ctx, Person{Sub: "s1", Localpart: "alice=mi.example"},
		acct("mi.example", "1", "Alice", "t1")); err != nil {
		t.Fatal(err)
	}
	// Admin CLI lookup ignores case; the stored acct keeps its form.
	a, err := s.AccountByAcctFold(ctx, "alice@MI.EXAMPLE")
	if err != nil || a == nil || a.Acct != "Alice@mi.example" {
		t.Fatalf("fold lookup %+v %v", a, err)
	}
	if err := s.SetMatrixLocked(ctx, "s1", true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMatrixLogout(ctx, "s1", time.Now()); err != nil {
		t.Fatal(err)
	}
	p, _ := s.GetPerson(ctx, "s1")
	if !p.MatrixLocked || p.MatrixLockedAt.IsZero() || p.MatrixLogoutAt.IsZero() {
		t.Fatalf("matrix state %+v", p)
	}
	// Changing the target account clears the old account's record.
	if err := s.SetMatrixUserID(ctx, "s1", "@existing:example.org"); err != nil {
		t.Fatal(err)
	}
	p, _ = s.GetPerson(ctx, "s1")
	if p.MatrixUserID != "@existing:example.org" || p.MatrixLocked || !p.MatrixLogoutAt.IsZero() {
		t.Fatalf("after set-matrix-user %+v", p)
	}
	persons, err := s.ListPersons(ctx)
	if err != nil || len(persons) != 1 || persons[0].Sub != "s1" {
		t.Fatalf("list %+v %v", persons, err)
	}
	if err := s.SetMatrixUserID(ctx, "nobody", "@x:y"); err != ErrNotFound {
		t.Errorf("unknown person: %v", err)
	}
}

func TestMigrateFromV1(t *testing.T) {
	// A v1 database (M5) gains the matrix columns without losing rows.
	path := filepath.Join(t.TempDir(), "bridge.db")
	key := make([]byte, 32)
	s, err := OpenSQLite(ctx, path, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreatePerson(ctx, Person{Sub: "s1", Localpart: "a=h"},
		acct("h", "1", "a", "t1")); err != nil {
		t.Fatal(err)
	}
	// Roll the schema back to v1 by hand, as an M5 database would look.
	for _, q := range []string{
		`DROP INDEX persons_localpart`,
		`DROP INDEX upstream_accounts_acct`,
		`CREATE UNIQUE INDEX upstream_accounts_acct ON upstream_accounts(acct)`,
		`ALTER TABLE persons DROP COLUMN matrix_user_id`,
		`ALTER TABLE persons DROP COLUMN matrix_locked`,
		`ALTER TABLE persons DROP COLUMN matrix_locked_at`,
		`ALTER TABLE persons DROP COLUMN matrix_logout_at`,
		`ALTER TABLE persons DROP COLUMN session_gen`,
		`DROP TABLE person_tombstones`,
		`DROP TABLE unlinked_accounts`,
		`UPDATE schema_meta SET version = 1`,
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	s2, err := OpenSQLite(ctx, path, key)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	p, err := s2.GetPerson(ctx, "s1")
	if err != nil || p == nil || p.Localpart != "a=h" || p.MatrixLocked {
		t.Fatalf("migrated person %+v %v", p, err)
	}
	var v int
	if err := s2.db.QueryRow(`SELECT version FROM schema_meta`).Scan(&v); err != nil || v != schemaVersion {
		t.Errorf("schema version %d %v", v, err)
	}
}

// The templated localpart can fold two different usernames onto one value
// (character replacement); the second person must get a suffix, not the
// same Matrix account and not a refusal.
func TestLocalpartCollisionSuffix(t *testing.T) {
	s := testStore(t)
	// Precondition: replacement really does collide this pair.
	a := identity.Localpart(identity.DefaultLocalpart, "a:b", "h.example")
	b := identity.Localpart(identity.DefaultLocalpart, "a_b", "h.example")
	if a != b {
		t.Fatalf("precondition: %q vs %q do not collide", a, b)
	}
	lp, err := s.CreatePerson(ctx, Person{Sub: "s1", Localpart: a}, acct("h.example", "1", "a:b", "t1"))
	if err != nil || lp != a {
		t.Fatalf("first: %q %v", lp, err)
	}
	lp, err = s.CreatePerson(ctx, Person{Sub: "s2", Localpart: b}, acct("h.example", "2", "a_b", "t2"))
	if err != nil || lp != a+"-2" {
		t.Fatalf("second: %q %v, want %q", lp, err, a+"-2")
	}
	// A third collision keeps counting past the taken suffix.
	lp, err = s.CreatePerson(ctx, Person{Sub: "s3", Localpart: a}, acct("h.example", "3", "a?b", "t3"))
	if err != nil || lp != a+"-3" {
		t.Fatalf("third: %q %v, want %q", lp, err, a+"-3")
	}
	// A natural localpart that already ends in -2 is skipped over.
	if _, err := s.CreatePerson(ctx, Person{Sub: "s4", Localpart: "x=h-2"}, acct("h", "4", "x2", "t4")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreatePerson(ctx, Person{Sub: "s5", Localpart: "x=h"}, acct("h", "5", "x", "t5")); err != nil {
		t.Fatal(err)
	}
	lp, err = s.CreatePerson(ctx, Person{Sub: "s6", Localpart: "x=h"}, acct("h2", "6", "x", "t6"))
	if err != nil || lp != "x=h-3" {
		t.Fatalf("past natural -2: %q %v, want x=h-3", lp, err)
	}
	// Stored values are the returned ones, and all distinct.
	seen := map[string]string{}
	persons, err := s.ListPersons(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range persons {
		if prev, dup := seen[p.Localpart]; dup {
			t.Errorf("localpart %q shared by %s and %s", p.Localpart, prev, p.Sub)
		}
		seen[p.Localpart] = p.Sub
	}
	if p, _ := s.GetPerson(ctx, "s2"); p == nil || p.Localpart != a+"-2" {
		t.Errorf("stored s2: %+v", p)
	}
	// The unique index itself refuses a direct duplicate.
	if _, err := s.db.Exec(`INSERT INTO persons (sub, created_at, state, localpart, primary_host, primary_id)
		VALUES ('sx', 0, 'active', ?, 'h', '9')`, a); err == nil {
		t.Error("duplicate localpart insert accepted; unique index missing")
	}
}

// Acct identity folds letter case: a case variant with a different
// internal ID is a conflict, while the same account may change its case.
func TestAcctCaseFold(t *testing.T) {
	s := testStore(t)
	if _, err := s.CreatePerson(ctx, Person{Sub: "s1", Localpart: "alice=mi.example"},
		acct("mi.example", "1", "Alice", "t1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreatePerson(ctx, Person{Sub: "s2", Localpart: "other=h"},
		acct("h", "2", "other", "t2")); err != nil {
		t.Fatal(err)
	}
	// Lookup folds; the stored form keeps the upstream's case.
	got, err := s.AccountByAcct(ctx, "ALICE@MI.EXAMPLE")
	if err != nil || got == nil || got.ID != "1" || got.Acct != "Alice@mi.example" {
		t.Fatalf("fold lookup: %+v %v", got, err)
	}
	// Same acct in another case, different internal ID: conflict, both
	// when linking and when creating.
	if _, err := s.LinkAccount(ctx, "s2", acct("mi.example", "99", "alice", "tx")); !errors.Is(err, ErrAcctConflict) {
		t.Errorf("link case-variant acct: %v", err)
	}
	if _, err := s.CreatePerson(ctx, Person{Sub: "s3", Localpart: "alice2=mi.example"},
		acct("mi.example", "99", "ALICE", "tx")); !errors.Is(err, ErrAcctConflict) {
		t.Errorf("create case-variant acct: %v", err)
	}
	// The unique index itself refuses a case-variant duplicate.
	if _, err := s.db.Exec(`INSERT INTO upstream_accounts
		(host, upstream_id, person_sub, acct, username, software, method, profile, created_at)
		VALUES ('mi.example', '77', 's2', 'alice@mi.example', 'okin', 'misskey', 'miauth', '{}', 0)`); err == nil {
		t.Error("case-variant acct insert accepted; lower(acct) unique index missing")
	}
	// The same account logging in with changed case refreshes in place.
	if _, err := s.RefreshLogin(ctx, acct("mi.example", "1", "alice", "t1b")); err != nil {
		t.Fatalf("refresh with changed case: %v", err)
	}
	got, _ = s.AccountByAcct(ctx, "Alice@mi.example")
	if got == nil || got.Acct != "alice@mi.example" || got.ID != "1" {
		t.Errorf("after case change: %+v", got)
	}
}

// A v2 database holding duplicates must not migrate by guessing: opening
// fails, names the duplicates, and leaves the version at 2. Once an admin
// resolves them by hand, the same database migrates.
func TestMigrateV3DuplicatesRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bridge.db")
	key := make([]byte, 32)
	s, err := OpenSQLite(ctx, path, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreatePerson(ctx, Person{Sub: "s1", Localpart: "alice=mi.example"},
		acct("mi.example", "1", "Alice", "t1")); err != nil {
		t.Fatal(err)
	}
	// Roll back to the v2 shape, then plant the duplicates v2 allowed:
	// a shared localpart and an acct differing only in case.
	for _, q := range []string{
		`DROP INDEX persons_localpart`,
		`DROP INDEX upstream_accounts_acct`,
		`ALTER TABLE persons DROP COLUMN session_gen`,
		`DROP TABLE person_tombstones`,
		`DROP TABLE unlinked_accounts`,
		`CREATE UNIQUE INDEX upstream_accounts_acct ON upstream_accounts(acct)`,
		`INSERT INTO persons (sub, created_at, state, localpart, primary_host, primary_id)
			VALUES ('s2', 0, 'active', 'alice=mi.example', 'mi.example', '99')`,
		`INSERT INTO upstream_accounts
			(host, upstream_id, person_sub, acct, username, software, method, profile, created_at)
			VALUES ('mi.example', '99', 's2', 'alice@mi.example', 'okin', 'misskey', 'miauth', '{}', 0)`,
		`UPDATE schema_meta SET version = 2`,
	} {
		if _, err := s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()

	if _, err := OpenSQLite(ctx, path, key); err == nil ||
		!strings.Contains(err.Error(), "alice@mi.example") ||
		!strings.Contains(err.Error(), "alice=mi.example") {
		t.Fatalf("duplicate migration: %v", err)
	}
	// Nothing changed: version is still 2 and both rows remain.
	s, err = OpenSQLite(ctx, path, key)
	if err == nil {
		s.Close()
		t.Fatal("second open migrated over duplicates")
	}
	// Resolve by hand (drop the duplicate person) over a direct
	// connection, as an admin would, then it migrates.
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM upstream_accounts WHERE upstream_id = '99'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM persons WHERE sub = 's2'`); err != nil {
		t.Fatal(err)
	}
	var v int
	if err := db.QueryRow(`SELECT version FROM schema_meta`).Scan(&v); err != nil || v != 2 {
		t.Errorf("version after refused migration: %d %v, want 2", v, err)
	}
	db.Close()
	s, err = OpenSQLite(ctx, path, key)
	if err != nil {
		t.Fatalf("migrate after manual fix: %v", err)
	}
	defer s.Close()
	if err := s.db.QueryRow(`SELECT version FROM schema_meta`).Scan(&v); err != nil || v != schemaVersion {
		t.Errorf("schema version %d %v", v, err)
	}
	if p, _ := s.GetPerson(ctx, "s1"); p == nil || p.Localpart != "alice=mi.example" {
		t.Errorf("surviving person: %+v", p)
	}
}

// Session generations and withdrawal tombstones (spec 5): bumping the
// generation invalidates issued sessions, withdrawal leaves a
// tombstone so re-registration starts past the old generation, and
// tombstones are pruned once they outlast every session they guard.
func TestSessionGenAndTombstone(t *testing.T) {
	s := testStore(t)
	now := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	s.WithClock(func() time.Time { return now })
	if _, err := s.CreatePerson(ctx, Person{Sub: "s1", Localpart: "a=h"}, acct("h", "1", "a", "t1")); err != nil {
		t.Fatal(err)
	}
	p, _ := s.GetPerson(ctx, "s1")
	if p.SessionGen != 1 {
		t.Fatalf("initial generation %d", p.SessionGen)
	}
	gen, err := s.BumpSessionGen(ctx, "s1")
	if err != nil || gen != 2 {
		t.Fatalf("bump: %d %v", gen, err)
	}
	if _, err := s.BumpSessionGen(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("bump unknown: %v", err)
	}
	if _, err := s.DeletePerson(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	var tombGen int64
	if err := s.db.QueryRow(`SELECT session_gen FROM person_tombstones WHERE sub = 's1'`).Scan(&tombGen); err != nil || tombGen != 2 {
		t.Fatalf("tombstone: gen=%d err=%v", tombGen, err)
	}
	// Re-registering the same sub starts past the tombstone generation,
	// and the tombstone is consumed.
	if _, err := s.CreatePerson(ctx, Person{Sub: "s1", Localpart: "a=h"}, acct("h", "1", "a", "t2")); err != nil {
		t.Fatal(err)
	}
	p, _ = s.GetPerson(ctx, "s1")
	if p.SessionGen != 3 {
		t.Errorf("generation after re-registration %d, want 3", p.SessionGen)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM person_tombstones WHERE sub = 's1'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("tombstone rows after re-registration: %d %v", n, err)
	}

	// Past the retention, the tombstone is pruned opportunistically and
	// the generation may start over: every session it guarded has
	// expired by then (30-day session, 90-day tombstone).
	if _, err := s.DeletePerson(ctx, "s1"); err != nil {
		t.Fatal(err)
	}
	now = now.Add(PersonTombstoneRetention + time.Hour)
	if _, err := s.CreatePerson(ctx, Person{Sub: "s2", Localpart: "b=h"}, acct("h", "2", "b", "t3")); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM person_tombstones`).Scan(&n); err != nil || n != 0 {
		t.Errorf("expired tombstones not pruned: %d %v", n, err)
	}
	if _, err := s.CreatePerson(ctx, Person{Sub: "s1", Localpart: "a=h"}, acct("h", "1", "a", "t4")); err != nil {
		t.Fatal(err)
	}
	p, _ = s.GetPerson(ctx, "s1")
	if p.SessionGen != 1 {
		t.Errorf("generation after tombstone expiry %d, want 1", p.SessionGen)
	}
}

// Unlink-cooldown tombstones (spec 6) are written in the unlink
// transaction when a hash is given, and pruned at expiry.
func TestUnlinkedTombstone(t *testing.T) {
	s := testStore(t)
	now := time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC)
	s.WithClock(func() time.Time { return now })
	if _, err := s.CreatePerson(ctx, Person{Sub: "s1", Localpart: "a=h"}, acct("h", "1", "a", "t1")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LinkAccount(ctx, "s1", acct("h2", "2", "a", "t2")); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlink(ctx, "s1", "h2", "2", "hash-2"); err != nil {
		t.Fatal(err)
	}
	tomb, err := s.GetUnlinked(ctx, "hash-2")
	if err != nil || tomb == nil || tomb.FormerSub != "s1" || !tomb.UnlinkedAt.Equal(now) {
		t.Fatalf("tombstone: %+v %v", tomb, err)
	}
	// Pruning before expiry keeps it; at expiry it goes.
	if err := s.PruneUnlinked(ctx, now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if tomb, _ := s.GetUnlinked(ctx, "hash-2"); tomb == nil {
		t.Error("tombstone pruned before expiry")
	}
	if err := s.PruneUnlinked(ctx, now); err != nil {
		t.Fatal(err)
	}
	if tomb, _ := s.GetUnlinked(ctx, "hash-2"); tomb != nil {
		t.Errorf("tombstone kept at expiry: %+v", tomb)
	}
	// No hash, no tombstone (cooldown disabled).
	if _, err := s.LinkAccount(ctx, "s1", acct("h2", "2", "a", "t2b")); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlink(ctx, "s1", "h2", "2", ""); err != nil {
		t.Fatal(err)
	}
	if tomb, _ := s.GetUnlinked(ctx, "hash-2"); tomb != nil {
		t.Errorf("tombstone written without hash: %+v", tomb)
	}
}
