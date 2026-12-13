// Package store is the database behind the sqlite and postgres modes
// (spec 12): persons, their upstream accounts with encrypted tokens,
// Mastodon app registrations, held hosts and the audit log. One schema and
// one set of queries serve both dialects; times are Unix seconds and
// booleans are integers so the SQL stays portable.
package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/identity"
)

// Dialect is sqlite (single node) or postgres (several nodes).
type Dialect int

const (
	SQLite Dialect = iota
	Postgres
)

func (d Dialect) String() string {
	if d == Postgres {
		return "postgres"
	}
	return "sqlite"
}

// Store is safe for concurrent use.
type Store struct {
	db      *sql.DB
	dialect Dialect
	aead    cipher.AEAD // upstream token encryption (spec 3)
	now     func() time.Time
}

// WithClock is for tests.
func (s *Store) WithClock(now func() time.Time) *Store { s.now = now; return s }

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// OpenSQLite opens (creating if needed) the database file at path and
// migrates it. upstreamKey is the 32-byte token encryption key, kept in a
// file apart from the database (spec 12).
func OpenSQLite(ctx context.Context, path string, upstreamKey []byte) (*Store, error) {
	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	if path == ":memory:" {
		dsn = "file::memory:?cache=shared&_pragma=foreign_keys(1)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// One connection: sqlite mode is single-node and this keeps writers
	// from meeting "database is locked".
	db.SetMaxOpenConns(1)
	return open(ctx, db, SQLite, upstreamKey)
}

// OpenPostgres opens the database at dsn (a postgres:// URL or keyword
// string, read from a file by the caller so the password stays out of the
// shared config) and migrates it.
func OpenPostgres(ctx context.Context, dsn string, upstreamKey []byte) (*Store, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	return open(ctx, db, Postgres, upstreamKey)
}

func open(ctx context.Context, db *sql.DB, d Dialect, key []byte) (*Store, error) {
	if len(key) != 32 {
		db.Close()
		return nil, errors.New("store: upstream key must be 32 bytes")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		db.Close()
		return nil, err
	}
	a, err := cipher.NewGCM(b)
	if err != nil {
		db.Close()
		return nil, err
	}
	s := &Store{db: db, dialect: d, aead: a, now: time.Now}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// schemaVersion is bumped when a migration is added below.
const schemaVersion = 5

// PersonTombstoneRetention is how long a withdrawal tombstone is kept
// (spec 5). It must outlast the 30-day bridge session, so a session
// issued before withdrawal can never match a re-registered person;
// 90 days leaves margin for clock differences between nodes.
const PersonTombstoneRetention = 90 * 24 * time.Hour

var migrations = []string{`
CREATE TABLE IF NOT EXISTS persons (
	sub TEXT PRIMARY KEY,
	created_at INTEGER NOT NULL,
	state TEXT NOT NULL DEFAULT 'active',
	localpart TEXT NOT NULL,
	primary_host TEXT NOT NULL,
	primary_id TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS upstream_accounts (
	host TEXT NOT NULL,
	upstream_id TEXT NOT NULL,
	person_sub TEXT NOT NULL REFERENCES persons(sub) ON DELETE CASCADE,
	acct TEXT NOT NULL,
	username TEXT NOT NULL,
	software TEXT NOT NULL,
	method TEXT NOT NULL,
	api_host TEXT NOT NULL DEFAULT '',
	auth_url TEXT NOT NULL DEFAULT '',
	token_url TEXT NOT NULL DEFAULT '',
	profile TEXT NOT NULL,
	token_enc TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	last_login_at INTEGER NOT NULL DEFAULT 0,
	last_check_at INTEGER NOT NULL DEFAULT 0,
	last_ok_at INTEGER NOT NULL DEFAULT 0,
	fail_count INTEGER NOT NULL DEFAULT 0,
	grace_since INTEGER NOT NULL DEFAULT 0,
	dead_reason TEXT NOT NULL DEFAULT '',
	dead_at INTEGER NOT NULL DEFAULT 0,
	claim_until INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (host, upstream_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS upstream_accounts_acct ON upstream_accounts(acct);
CREATE INDEX IF NOT EXISTS upstream_accounts_person ON upstream_accounts(person_sub);
CREATE INDEX IF NOT EXISTS upstream_accounts_due ON upstream_accounts(last_check_at);
CREATE TABLE IF NOT EXISTS mastodon_apps (
	host TEXT PRIMARY KEY,
	client_id TEXT NOT NULL,
	client_secret TEXT NOT NULL,
	scope TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS held_hosts (
	host TEXT PRIMARY KEY,
	held_at INTEGER NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	approved_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS audit_log (
	id INTEGER PRIMARY KEY,
	at INTEGER NOT NULL,
	event TEXT NOT NULL,
	sub TEXT NOT NULL DEFAULT '',
	acct TEXT NOT NULL DEFAULT '',
	detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS audit_log_at ON audit_log(at);
`, `
ALTER TABLE persons ADD COLUMN matrix_user_id TEXT NOT NULL DEFAULT '';
ALTER TABLE persons ADD COLUMN matrix_locked INTEGER NOT NULL DEFAULT 0;
ALTER TABLE persons ADD COLUMN matrix_locked_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE persons ADD COLUMN matrix_logout_at INTEGER NOT NULL DEFAULT 0;
`, `
DROP INDEX IF EXISTS upstream_accounts_acct;
CREATE UNIQUE INDEX upstream_accounts_acct ON upstream_accounts(lower(acct));
CREATE UNIQUE INDEX persons_localpart ON persons(localpart);
`, `
ALTER TABLE persons ADD COLUMN session_gen INTEGER NOT NULL DEFAULT 1;
CREATE TABLE IF NOT EXISTS person_tombstones (
	sub TEXT PRIMARY KEY,
	session_gen INTEGER NOT NULL,
	withdrawn_at INTEGER NOT NULL
);
`, `
CREATE TABLE IF NOT EXISTS unlinked_accounts (
	account_hash TEXT PRIMARY KEY,
	former_sub TEXT NOT NULL,
	unlinked_at INTEGER NOT NULL
);
`}

// migrate applies any missing migrations. It is deliberately simple: a
// version row in schema_meta, each migration in its own transaction.
// Several postgres nodes starting at once serialize on an advisory lock.
func (s *Store) migrate(ctx context.Context) error {
	if s.dialect == Postgres {
		if _, err := s.db.ExecContext(ctx, `SELECT pg_advisory_lock(727001)`); err != nil {
			return fmt.Errorf("store: migrate lock: %w", err)
		}
		defer s.db.ExecContext(ctx, `SELECT pg_advisory_unlock(727001)`)
	}
	if _, err := s.db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_meta (version INTEGER NOT NULL)`); err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	var v int
	err := s.db.QueryRowContext(ctx, `SELECT version FROM schema_meta`).Scan(&v)
	if err == sql.ErrNoRows {
		if _, err := s.db.ExecContext(ctx, `INSERT INTO schema_meta (version) VALUES (0)`); err != nil {
			return fmt.Errorf("store: migrate: %w", err)
		}
		v = 0
	} else if err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	if v > schemaVersion {
		return fmt.Errorf("store: database schema version %d is newer than this build (%d)", v, schemaVersion)
	}
	for v < schemaVersion {
		ddl := migrations[v]
		if s.dialect == Postgres {
			// audit_log.id autoincrements only in sqlite as written.
			ddl = strings.Replace(ddl, "id INTEGER PRIMARY KEY", "id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY", 1)
		}
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if v+1 == 3 {
			// The unique indexes below cannot be built over duplicates.
			// Refuse with the offending values instead of guessing which
			// person or account should win: merging or renaming here
			// could silently hand one person's Matrix account to
			// another. The transaction rolls back, the version stays
			// at 2, and an admin resolves the rows by hand (spec 12).
			if err := checkV3Duplicates(ctx, tx); err != nil {
				tx.Rollback()
				return err
			}
		}
		for _, stmt := range strings.Split(ddl, ";\n") {
			if strings.TrimSpace(stmt) == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				tx.Rollback()
				return fmt.Errorf("store: migrate to %d: %w", v+1, err)
			}
		}
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE schema_meta SET version = ?`), v+1); err != nil {
			tx.Rollback()
			return fmt.Errorf("store: migrate to %d: %w", v+1, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("store: migrate to %d: %w", v+1, err)
		}
		v++
	}
	return nil
}

// checkV3Duplicates reports rows that would break the v3 unique indexes:
// accts that differ only in letter case, and persons sharing a localpart.
func checkV3Duplicates(ctx context.Context, tx *sql.Tx) error {
	var problems []string
	for _, q := range []struct{ what, query string }{
		{"acct (case-insensitive)", `SELECT lower(acct), COUNT(*) FROM upstream_accounts
			GROUP BY lower(acct) HAVING COUNT(*) > 1 ORDER BY lower(acct) LIMIT 10`},
		{"localpart (case-insensitive)", `SELECT lower(localpart), COUNT(*) FROM persons
			GROUP BY lower(localpart) HAVING COUNT(*) > 1 ORDER BY lower(localpart) LIMIT 10`},
	} {
		rows, err := tx.QueryContext(ctx, q.query)
		if err != nil {
			return fmt.Errorf("store: migrate to 3: duplicate check: %w", err)
		}
		for rows.Next() {
			var value string
			var n int
			if err := rows.Scan(&value, &n); err != nil {
				rows.Close()
				return fmt.Errorf("store: migrate to 3: duplicate check: %w", err)
			}
			problems = append(problems, fmt.Sprintf("%s %q x%d", q.what, value, n))
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return fmt.Errorf("store: migrate to 3: duplicate check: %w", err)
		}
		rows.Close()
	}
	if len(problems) > 0 {
		return fmt.Errorf("store: migrate to 3: duplicates must be resolved by hand first (nothing was changed): %s",
			strings.Join(problems, "; "))
	}
	return nil
}

// q rewrites ? placeholders for postgres.
func (s *Store) q(query string) string {
	if s.dialect != Postgres {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			fmt.Fprintf(&b, "$%d", n)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}

func fromUnix(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.Unix(v, 0).UTC()
}

// encryptToken seals one upstream token, bound to its account so a row
// copied elsewhere does not open.
func (s *Store) encryptToken(host, id, token string) (string, error) {
	if token == "" {
		return "", nil
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := s.aead.Seal(nonce, nonce, []byte(token), []byte("fedimtx-bridge/upstream-token/v1|"+host+"|"+id))
	return base64.RawURLEncoding.EncodeToString(out), nil
}

func (s *Store) decryptToken(host, id, enc string) (string, error) {
	if enc == "" {
		return "", nil
	}
	b, err := base64.RawURLEncoding.DecodeString(enc)
	ns := s.aead.NonceSize()
	if err != nil || len(b) < ns+s.aead.Overhead() {
		return "", errors.New("store: stored token is unreadable")
	}
	pt, err := s.aead.Open(nil, b[:ns], b[ns:], []byte("fedimtx-bridge/upstream-token/v1|"+host+"|"+id))
	if err != nil {
		return "", errors.New("store: stored token does not open (wrong upstream key?)")
	}
	return string(pt), nil
}

// Person is one human the bridge knows (spec 4, 5, 12).
type Person struct {
	Sub         string
	CreatedAt   time.Time
	State       string // "active" or "dead" (no living account, spec 5)
	Localpart   string // fixed at creation, unique across persons; primary changes never move it
	PrimaryHost string
	PrimaryID   string
	// MatrixUserID is the downstream account on_dead acts on when it is
	// not @Localpart:server_name, e.g. an existing account linked with
	// the associate command (spec 11). Empty means the localpart form.
	// Set by the admin CLI; the bridge cannot learn it from OIDC.
	MatrixUserID string
	// MatrixLocked says the bridge locked the Matrix account (spec 9)
	// and has not unlocked it since. Only the bridge's own lock is
	// recorded, so revival never undoes a lock an admin set by hand.
	// SessionGen is the person's session generation (spec 5). Bridge
	// sessions carry the generation they were issued under; bumping it
	// (withdrawal and re-registration, or the admin CLI after a theft)
	// invalidates every session issued before.
	SessionGen     int64
	MatrixLocked   bool
	MatrixLockedAt time.Time
	// MatrixLogoutAt is when the bridge last logged out every device
	// for the current death. Cleared when the person is alive again, so
	// a later death logs out again but one death does not repeat.
	MatrixLogoutAt time.Time
}

// Account is one linked upstream account. Token is decrypted only when the
// caller asked for it (login rotation, liveness, withdrawal).
type Account struct {
	Host        string
	ID          string
	PersonSub   string
	Acct        string
	Username    string
	Software    string
	Method      string // miauth | misskey-oauth2 | mastodon
	APIHost     string // where the API lives when it is not Host (Mastodon WEB_DOMAIN); "" means Host
	AuthURL     string
	TokenURL    string
	Profile     identity.Identity
	Token       string
	CreatedAt   time.Time // first linked here
	LastLoginAt time.Time
	LastCheckAt time.Time
	LastOKAt    time.Time
	FailCount   int
	GraceSince  time.Time // host unreachable since (spec 8)
	DeadReason  string    // "" | suspended | deleted | memorial | host_gone
	DeadAt      time.Time
}

// Alive says whether the account counts toward the person's validity
// (spec 5). Denied hosts are the caller's policy, checked separately.
func (a Account) Alive() bool { return a.DeadReason == "" }

var (
	// ErrAccountTaken: the upstream account belongs to another person.
	ErrAccountTaken = errors.New("store: upstream account belongs to another person")
	// ErrAcctConflict: the acct is known with a different internal ID
	// (spec 4: treat as a different person, tell the admin).
	ErrAcctConflict = errors.New("store: acct known with a different internal id")
	// ErrMatrixTaken: the Matrix account is already another person's,
	// by recorded matrix_user_id or by localpart (spec 11). Linking an
	// existing Matrix account never suffixes or overwrites.
	ErrMatrixTaken = errors.New("store: matrix account belongs to another person")
	// ErrLastAccount: the last account cannot be unlinked (spec 5).
	ErrLastAccount = errors.New("store: last account cannot be unlinked")
	// ErrNotFound: no such person or account.
	ErrNotFound = errors.New("store: not found")
)

const accountCols = `host, upstream_id, person_sub, acct, username, software, method,
	api_host, auth_url, token_url, profile, token_enc, created_at, last_login_at,
	last_check_at, last_ok_at, fail_count, grace_since, dead_reason, dead_at`

func (s *Store) scanAccount(sc interface{ Scan(...any) error }, withToken bool) (*Account, error) {
	var a Account
	var profile, enc string
	var created, login, check, ok, grace, dead int64
	err := sc.Scan(&a.Host, &a.ID, &a.PersonSub, &a.Acct, &a.Username, &a.Software, &a.Method,
		&a.APIHost, &a.AuthURL, &a.TokenURL, &profile, &enc, &created, &login,
		&check, &ok, &a.FailCount, &grace, &a.DeadReason, &dead)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(profile), &a.Profile); err != nil {
		return nil, fmt.Errorf("store: profile of %s: %w", a.Acct, err)
	}
	a.CreatedAt, a.LastLoginAt = fromUnix(created), fromUnix(login)
	a.LastCheckAt, a.LastOKAt = fromUnix(check), fromUnix(ok)
	a.GraceSince, a.DeadAt = fromUnix(grace), fromUnix(dead)
	if withToken {
		tok, err := s.decryptToken(a.Host, a.ID, enc)
		if err != nil {
			return nil, err
		}
		a.Token = tok
	}
	return &a, nil
}

// GetAccount returns the account for (host, id), or nil when unknown.
func (s *Store) GetAccount(ctx context.Context, host, id string, withToken bool) (*Account, error) {
	row := s.db.QueryRowContext(ctx, s.q(`SELECT `+accountCols+` FROM upstream_accounts WHERE host = ? AND upstream_id = ?`), host, id)
	a, err := s.scanAccount(row, withToken)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return a, err
}

// AccountByAcct returns the account known under acct, or nil. Letter case
// is folded: acct is an identity, and "Okin@host" and "okin@host" must not
// become two people (spec 4). The stored form keeps the upstream's case.
func (s *Store) AccountByAcct(ctx context.Context, acct string) (*Account, error) {
	row := s.db.QueryRowContext(ctx, s.q(`SELECT `+accountCols+`
		FROM upstream_accounts WHERE lower(acct) = lower(?)`), acct)
	a, err := s.scanAccount(row, false)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return a, err
}

const personCols = `sub, created_at, state, localpart, primary_host, primary_id,
	matrix_user_id, matrix_locked, matrix_locked_at, matrix_logout_at, session_gen`

func scanPerson(sc interface{ Scan(...any) error }) (*Person, error) {
	var p Person
	var created, lockedAt, logoutAt int64
	var locked int
	err := sc.Scan(&p.Sub, &created, &p.State, &p.Localpart, &p.PrimaryHost, &p.PrimaryID,
		&p.MatrixUserID, &locked, &lockedAt, &logoutAt, &p.SessionGen)
	if err != nil {
		return nil, err
	}
	p.CreatedAt = fromUnix(created)
	p.MatrixLocked = locked != 0
	p.MatrixLockedAt, p.MatrixLogoutAt = fromUnix(lockedAt), fromUnix(logoutAt)
	return &p, nil
}

// AccountByAcctFold is AccountByAcct under the name the admin CLI uses,
// where a human types the acct. Both fold letter case.
func (s *Store) AccountByAcctFold(ctx context.Context, acct string) (*Account, error) {
	return s.AccountByAcct(ctx, acct)
}

// GetPerson returns the person, or nil when unknown.
func (s *Store) GetPerson(ctx context.Context, sub string) (*Person, error) {
	p, err := scanPerson(s.db.QueryRowContext(ctx,
		s.q(`SELECT `+personCols+` FROM persons WHERE sub = ?`), sub))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return p, err
}

// ListPersons returns everyone, oldest first. The on_dead sweep and the
// admin CLI use it; the bridge is small enough not to page.
func (s *Store) ListPersons(ctx context.Context) ([]Person, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+personCols+` FROM persons ORDER BY created_at, sub`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Person
	for rows.Next() {
		p, err := scanPerson(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// SetMatrixUserID records which Matrix account on_dead acts on (spec 9,
// 11); empty restores the @localpart:server_name form. Changing the
// target clears the locked/logged-out record: that record was about the
// old account, and the new one must be judged afresh.
func (s *Store) SetMatrixUserID(ctx context.Context, sub, userID string) error {
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE persons SET matrix_user_id = ?,
		matrix_locked = 0, matrix_locked_at = 0, matrix_logout_at = 0 WHERE sub = ?`),
		userID, sub)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// PersonByMatrixIdentity finds the person a Matrix account already
// belongs to, by recorded matrix_user_id or by localpart (the form a
// bridge-created account takes), or nil when nobody holds it. It is
// the conflict check before linking an existing Matrix account
// (spec 11): either match means the account is spoken for.
func (s *Store) PersonByMatrixIdentity(ctx context.Context, userID, localpart string) (*Person, error) {
	row := s.db.QueryRowContext(ctx, s.q(`SELECT `+personCols+` FROM persons
		WHERE matrix_user_id = ? OR lower(localpart) = lower(?)`), userID, localpart)
	p, err := scanPerson(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return p, err
}

// SetMatrixLocked records the bridge's own lock or unlock (spec 9).
func (s *Store) SetMatrixLocked(ctx context.Context, sub string, locked bool) error {
	v, at := 0, int64(0)
	if locked {
		v, at = 1, unix(s.now())
	}
	_, err := s.db.ExecContext(ctx, s.q(`UPDATE persons SET matrix_locked = ?,
		matrix_locked_at = ? WHERE sub = ?`), v, at, sub)
	return err
}

// SetMatrixLogout records (or with the zero time clears) the logout done
// for the current death (spec 9).
func (s *Store) SetMatrixLogout(ctx context.Context, sub string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, s.q(`UPDATE persons SET matrix_logout_at = ?
		WHERE sub = ?`), unix(at), sub)
	return err
}

// PersonAccounts lists a person's accounts, oldest link first.
func (s *Store) PersonAccounts(ctx context.Context, sub string, withTokens bool) ([]Account, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+accountCols+` FROM upstream_accounts
		WHERE person_sub = ? ORDER BY created_at, host, upstream_id`), sub)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Account
	for rows.Next() {
		a, err := s.scanAccount(rows, withTokens)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (s *Store) insertAccount(ctx context.Context, tx *sql.Tx, a Account) error {
	profile, err := json.Marshal(a.Profile)
	if err != nil {
		return err
	}
	enc, err := s.encryptToken(a.Host, a.ID, a.Token)
	if err != nil {
		return err
	}
	now := s.now()
	_, err = tx.ExecContext(ctx, s.q(`INSERT INTO upstream_accounts (`+accountCols+`)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		a.Host, a.ID, a.PersonSub, a.Acct, a.Username, a.Software, a.Method,
		a.APIHost, a.AuthURL, a.TokenURL, string(profile), enc,
		unix(now), unix(now), unix(now), unix(now), 0, 0, "", 0)
	return err
}

// checkLinkable enforces spec 4 and 5 inside a transaction: one upstream
// account belongs to one person, and a known acct with a different
// internal ID is a different person.
func (s *Store) checkLinkable(ctx context.Context, tx *sql.Tx, sub string, a Account) error {
	var owner string
	err := tx.QueryRowContext(ctx, s.q(`SELECT person_sub FROM upstream_accounts WHERE host = ? AND upstream_id = ?`),
		a.Host, a.ID).Scan(&owner)
	if err == nil {
		if owner != sub {
			return ErrAccountTaken
		}
		return nil // already this person's; caller refreshes it
	}
	if err != sql.ErrNoRows {
		return err
	}
	// Case-folded: an acct that differs only in letter case is the same
	// acct. The exact (host, id) row was handled above, so any folded
	// match here is a different account claiming the acct.
	var found int
	err = tx.QueryRowContext(ctx, s.q(`SELECT 1 FROM upstream_accounts
		WHERE lower(acct) = lower(?)`), a.Acct).Scan(&found)
	if err == nil {
		return ErrAcctConflict
	}
	if err != sql.ErrNoRows {
		return err
	}
	return nil
}

// CreatePerson makes a person with their first account and returns the
// localpart actually stored. The sub is computed by the caller (spec 4)
// and never changes after. The localpart is the caller's candidate
// (spec 11): when another person already holds it — template character
// replacement can fold two usernames onto one localpart — the new person
// gets "-2", "-3", ... appended until it is unique, rather than being
// refused or silently sharing a Matrix account. Allocation folds letter
// case too, so a case variant cannot slip past.
func (s *Store) CreatePerson(ctx context.Context, p Person, a Account) (string, error) {
	// A concurrent creation on another node can take the candidate
	// between the check and the insert; the unique index then refuses
	// the insert and the whole attempt retries with the next suffix.
	for attempt := 0; attempt < 100; attempt++ {
		localpart, retry, err := s.createPersonOnce(ctx, p, a)
		if err == nil {
			return localpart, nil
		}
		if !retry {
			return "", err
		}
	}
	return "", errors.New("store: could not allocate a unique localpart")
}

func (s *Store) createPersonOnce(ctx context.Context, p Person, a Account) (localpart string, retry bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	if err := s.checkLinkable(ctx, tx, p.Sub, a); err != nil {
		return "", false, err
	}
	// Session generation (spec 5): a person re-registering after
	// withdrawal with the same first account gets the same sub back,
	// so the generation must move past the tombstone's or a session
	// issued before withdrawal would revive. Expired tombstones are
	// pruned here; by then every session they guarded has expired too.
	if err := s.prunePersonTombstones(ctx, tx); err != nil {
		return "", false, err
	}
	gen := int64(1)
	var tombGen int64
	err = tx.QueryRowContext(ctx, s.q(`SELECT session_gen FROM person_tombstones WHERE sub = ?`),
		p.Sub).Scan(&tombGen)
	if err == nil {
		gen = tombGen + 1
	} else if err != sql.ErrNoRows {
		return "", false, err
	}
	localpart = p.Localpart
	if p.MatrixUserID != "" {
		// Linking an existing Matrix account (spec 11): the localpart
		// is that account's own and must be stored exactly, never
		// suffixed into a different account, and the Matrix account
		// must not already be another person's. Either clash refuses
		// the creation whole; nothing is overwritten.
		var taken int
		err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM persons
			WHERE matrix_user_id = ? OR lower(localpart) = lower(?)`),
			p.MatrixUserID, localpart).Scan(&taken)
		if err != nil {
			return "", false, err
		}
		if taken > 0 {
			return "", false, ErrMatrixTaken
		}
	} else {
		for n := 2; ; n++ {
			var taken int
			err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM persons
				WHERE lower(localpart) = lower(?)`), localpart).Scan(&taken)
			if err != nil {
				return "", false, err
			}
			if taken == 0 {
				break
			}
			localpart = fmt.Sprintf("%s-%d", p.Localpart, n)
		}
	}
	if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO persons (sub, created_at, state, localpart, primary_host, primary_id, session_gen, matrix_user_id)
		VALUES (?, ?, 'active', ?, ?, ?, ?, ?)`), p.Sub, unix(s.now()), localpart, a.Host, a.ID, gen, p.MatrixUserID); err != nil {
		// Retry only when the candidate really was taken under us;
		// any other failure (a sub clash, say) is the caller's error.
		tx.Rollback()
		var taken int
		qerr := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM persons
			WHERE lower(localpart) = lower(?) AND sub <> ?`), localpart, p.Sub).Scan(&taken)
		if qerr == nil && taken > 0 {
			return "", true, err
		}
		return "", false, err
	}
	a.PersonSub = p.Sub
	if err := s.insertAccount(ctx, tx, a); err != nil {
		return "", false, err
	}
	// The tombstone has done its work: the new person's generation is
	// already past it, and the next withdrawal writes a fresh one.
	if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM person_tombstones WHERE sub = ?`), p.Sub); err != nil {
		return "", false, err
	}
	if err := tx.Commit(); err != nil {
		return "", false, err
	}
	return localpart, false, nil
}

// prunePersonTombstones drops tombstones past their retention. Called
// opportunistically inside write transactions; there is no sweeper.
func (s *Store) prunePersonTombstones(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, s.q(`DELETE FROM person_tombstones WHERE withdrawn_at <= ?`),
		unix(s.now().Add(-PersonTombstoneRetention)))
	return err
}

// BumpSessionGen advances a person's session generation, invalidating
// every bridge session issued so far (spec 5). The admin CLI uses it
// when a session may have been stolen; the person logs in again
// downstream to get a fresh one. Returns the new generation.
func (s *Store) BumpSessionGen(ctx context.Context, sub string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, s.q(`UPDATE persons SET session_gen = session_gen + 1 WHERE sub = ?`), sub)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrNotFound
	}
	var gen int64
	if err := tx.QueryRowContext(ctx, s.q(`SELECT session_gen FROM persons WHERE sub = ?`), sub).Scan(&gen); err != nil {
		return 0, err
	}
	return gen, tx.Commit()
}

// LinkAccount adds an account to an existing person (spec 5), or refreshes
// it when it is already theirs. It returns the previously stored token so
// the caller can revoke it (spec 3); empty when there was none.
func (s *Store) LinkAccount(ctx context.Context, sub string, a Account) (oldToken string, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if err := s.checkLinkable(ctx, tx, sub, a); err != nil {
		return "", err
	}
	var enc string
	err = tx.QueryRowContext(ctx, s.q(`SELECT token_enc FROM upstream_accounts WHERE host = ? AND upstream_id = ?`),
		a.Host, a.ID).Scan(&enc)
	if err == sql.ErrNoRows {
		a.PersonSub = sub
		if err := s.insertAccount(ctx, tx, a); err != nil {
			return "", err
		}
		return "", tx.Commit()
	}
	if err != nil {
		return "", err
	}
	old, err := s.decryptToken(a.Host, a.ID, enc)
	if err != nil {
		return "", err
	}
	if err := s.refreshAccount(ctx, tx, a); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return old, nil
}

// RefreshLogin records a login on an already-linked account: new profile,
// new token, death and failure state cleared (logging in proves it lives).
// Returns the previously stored token for revocation.
func (s *Store) RefreshLogin(ctx context.Context, a Account) (oldToken string, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var enc string
	err = tx.QueryRowContext(ctx, s.q(`SELECT token_enc FROM upstream_accounts WHERE host = ? AND upstream_id = ?`),
		a.Host, a.ID).Scan(&enc)
	if err == sql.ErrNoRows {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	old, err := s.decryptToken(a.Host, a.ID, enc)
	if err != nil {
		return "", err
	}
	if err := s.refreshAccount(ctx, tx, a); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return old, nil
}

func (s *Store) refreshAccount(ctx context.Context, tx *sql.Tx, a Account) error {
	profile, err := json.Marshal(a.Profile)
	if err != nil {
		return err
	}
	enc, err := s.encryptToken(a.Host, a.ID, a.Token)
	if err != nil {
		return err
	}
	now := unix(s.now())
	_, err = tx.ExecContext(ctx, s.q(`UPDATE upstream_accounts SET acct = ?, username = ?, software = ?,
		method = ?, api_host = ?, auth_url = ?, token_url = ?, profile = ?, token_enc = ?,
		last_login_at = ?, last_check_at = ?, last_ok_at = ?, fail_count = 0, grace_since = 0,
		dead_reason = '', dead_at = 0, claim_until = 0
		WHERE host = ? AND upstream_id = ?`),
		a.Acct, a.Username, a.Software, a.Method, a.APIHost, a.AuthURL, a.TokenURL,
		string(profile), enc, now, now, now, a.Host, a.ID)
	return err
}

// Unlink removes one account (spec 5). The last one stays. When the
// primary goes, the oldest remaining account becomes primary; the stored
// localpart does not move. When tombstoneHash is non-empty, the
// unlink-cooldown tombstone (spec 6) is written in the same
// transaction, so there is no window where the account is unlinked but
// the cooldown does not yet apply. Empty means the cooldown is
// disabled and nothing is kept.
func (s *Store) Unlink(ctx context.Context, sub, host, id, tombstoneHash string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, s.q(`SELECT host, upstream_id FROM upstream_accounts
		WHERE person_sub = ? ORDER BY created_at, host, upstream_id`), sub)
	if err != nil {
		return err
	}
	type key struct{ host, id string }
	var keys []key
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.host, &k.id); err != nil {
			rows.Close()
			return err
		}
		keys = append(keys, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	found := false
	var rest []key
	for _, k := range keys {
		if k.host == host && k.id == id {
			found = true
		} else {
			rest = append(rest, k)
		}
	}
	if !found {
		return ErrNotFound
	}
	if len(rest) == 0 {
		return ErrLastAccount
	}
	if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM upstream_accounts WHERE host = ? AND upstream_id = ?`), host, id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.q(`UPDATE persons SET primary_host = ?, primary_id = ?
		WHERE sub = ? AND primary_host = ? AND primary_id = ?`),
		rest[0].host, rest[0].id, sub, host, id); err != nil {
		return err
	}
	if tombstoneHash != "" {
		if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM unlinked_accounts WHERE account_hash = ?`),
			tombstoneHash); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO unlinked_accounts (account_hash, former_sub, unlinked_at)
			VALUES (?, ?, ?)`), tombstoneHash, sub, unix(s.now())); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UnlinkedTombstone is the cooldown record for one unlinked account
// (spec 6): the account's hash (identity.UnlinkedHash, never the acct
// itself), the person it was unlinked from, and when.
type UnlinkedTombstone struct {
	Hash       string
	FormerSub  string
	UnlinkedAt time.Time
}

// GetUnlinked returns the tombstone for hash, or nil when there is none.
func (s *Store) GetUnlinked(ctx context.Context, hash string) (*UnlinkedTombstone, error) {
	var t UnlinkedTombstone
	var at int64
	err := s.db.QueryRowContext(ctx, s.q(`SELECT account_hash, former_sub, unlinked_at
		FROM unlinked_accounts WHERE account_hash = ?`), hash).Scan(&t.Hash, &t.FormerSub, &at)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t.UnlinkedAt = fromUnix(at)
	return &t, nil
}

// DeleteUnlinked drops a tombstone: the account has been linked again,
// the cooldown was disabled, or its former person withdrew with the
// account still linked (withdrawal sets no cooldown, spec 6).
func (s *Store) DeleteUnlinked(ctx context.Context, hash string) error {
	_, err := s.db.ExecContext(ctx, s.q(`DELETE FROM unlinked_accounts WHERE account_hash = ?`), hash)
	return err
}

// PruneUnlinked drops tombstones unlinked at or before cutoff, i.e.
// whose cooldown has expired. Called opportunistically when a cooldown
// is checked; there is no sweeper.
func (s *Store) PruneUnlinked(ctx context.Context, cutoff time.Time) error {
	_, err := s.db.ExecContext(ctx, s.q(`DELETE FROM unlinked_accounts WHERE unlinked_at <= ?`),
		unix(cutoff))
	return err
}

// SetPrimary makes one of the person's accounts primary (spec 5).
func (s *Store) SetPrimary(ctx context.Context, sub, host, id string) error {
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE persons SET primary_host = ?, primary_id = ? WHERE sub = ?
		AND EXISTS (SELECT 1 FROM upstream_accounts WHERE person_sub = ? AND host = ? AND upstream_id = ?)`),
		host, id, sub, sub, host, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetPersonState records active/dead (spec 5 validity, 9).
func (s *Store) SetPersonState(ctx context.Context, sub, state string) error {
	_, err := s.db.ExecContext(ctx, s.q(`UPDATE persons SET state = ? WHERE sub = ?`), state, sub)
	return err
}

// DeletePerson removes a person and all accounts (withdrawal, spec 5),
// returning the accounts with tokens so the caller can revoke them. A
// tombstone with the person's session generation stays behind for
// PersonTombstoneRetention: re-registering with the same first account
// reproduces the same sub, and without the tombstone a bridge session
// issued before withdrawal would match the new person again.
func (s *Store) DeletePerson(ctx context.Context, sub string) ([]Account, error) {
	accts, err := s.PersonAccounts(ctx, sub, true)
	if err != nil {
		return nil, err
	}
	person, err := s.GetPerson(ctx, sub)
	if err != nil {
		return nil, err
	}
	if person == nil {
		return nil, ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := s.prunePersonTombstones(ctx, tx); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM person_tombstones WHERE sub = ?`), sub); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO person_tombstones (sub, session_gen, withdrawn_at)
		VALUES (?, ?, ?)`), sub, person.SessionGen, unix(s.now())); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM upstream_accounts WHERE person_sub = ?`), sub); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM persons WHERE sub = ?`), sub); err != nil {
		return nil, err
	}
	return accts, tx.Commit()
}

// HeldHost is a host whose new-person creation is paused (spec 6).
type HeldHost struct {
	Host       string
	HeldAt     time.Time
	Reason     string
	ApprovedAt time.Time
}

// IsHeld says whether new people from host are currently refused.
func (s *Store) IsHeld(ctx context.Context, host string) (bool, error) {
	var approved int64
	err := s.db.QueryRowContext(ctx, s.q(`SELECT approved_at FROM held_hosts WHERE host = ?`), host).Scan(&approved)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return approved == 0, nil
}

// HoldInfo reports whether host is held, or was held and approved since.
// An approved record is consumed by the next new-person login, which
// resets the creation window (see gate.ResetHost).
func (s *Store) HoldInfo(ctx context.Context, host string) (held, approved bool, err error) {
	var approvedAt int64
	err = s.db.QueryRowContext(ctx, s.q(`SELECT approved_at FROM held_hosts WHERE host = ?`), host).Scan(&approvedAt)
	if err == sql.ErrNoRows {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	return approvedAt == 0, approvedAt != 0, nil
}

// ClearHold removes a hold record (approval consumed).
func (s *Store) ClearHold(ctx context.Context, host string) error {
	_, err := s.db.ExecContext(ctx, s.q(`DELETE FROM held_hosts WHERE host = ?`), host)
	return err
}

// HoldHost pauses new-person creation from host. Holding an approved host
// holds it again; the approval is cleared.
func (s *Store) HoldHost(ctx context.Context, host, reason string) error {
	// INSERT OR REPLACE / ON CONFLICT differ; delete then insert in a tx.
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM held_hosts WHERE host = ?`), host); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO held_hosts (host, held_at, reason, approved_at) VALUES (?, ?, ?, 0)`),
		host, unix(s.now()), reason); err != nil {
		return err
	}
	return tx.Commit()
}

// ApproveHost lifts a hold (admin approval, spec 6). The row stays as the
// record; a later breach holds the host again.
func (s *Store) ApproveHost(ctx context.Context, host string) error {
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE held_hosts SET approved_at = ? WHERE host = ?`), unix(s.now()), host)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// HeldHosts lists holds, newest first.
func (s *Store) HeldHosts(ctx context.Context) ([]HeldHost, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT host, held_at, reason, approved_at FROM held_hosts ORDER BY held_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HeldHost
	for rows.Next() {
		var h HeldHost
		var held, approved int64
		if err := rows.Scan(&h.Host, &held, &h.Reason, &approved); err != nil {
			return nil, err
		}
		h.HeldAt, h.ApprovedAt = fromUnix(held), fromUnix(approved)
		out = append(out, h)
	}
	return out, rows.Err()
}

// MastodonApp is a cached app registration (spec 12). Host is the key the
// mastodon client uses (the API base URL).
type MastodonApp struct {
	Host         string
	ClientID     string
	ClientSecret string
	Scope        string
}

// GetMastodonApp returns nil, nil when absent.
func (s *Store) GetMastodonApp(ctx context.Context, host string) (*MastodonApp, error) {
	var a MastodonApp
	err := s.db.QueryRowContext(ctx, s.q(`SELECT host, client_id, client_secret, scope FROM mastodon_apps WHERE host = ?`), host).
		Scan(&a.Host, &a.ClientID, &a.ClientSecret, &a.Scope)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) PutMastodonApp(ctx context.Context, a MastodonApp) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM mastodon_apps WHERE host = ?`), a.Host); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO mastodon_apps (host, client_id, client_secret, scope) VALUES (?, ?, ?, ?)`),
		a.Host, a.ClientID, a.ClientSecret, a.Scope); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) DeleteMastodonApp(ctx context.Context, host string) error {
	_, err := s.db.ExecContext(ctx, s.q(`DELETE FROM mastodon_apps WHERE host = ?`), host)
	return err
}

// Audit records one event (login, link, stop; spec 12). Detail must never
// carry a token or secret.
func (s *Store) Audit(ctx context.Context, event, sub, acct, detail string) error {
	_, err := s.db.ExecContext(ctx, s.q(`INSERT INTO audit_log (at, event, sub, acct, detail) VALUES (?, ?, ?, ?, ?)`),
		unix(s.now()), event, sub, acct, detail)
	return err
}

// PruneAudit drops entries older than before (90 days, spec 12).
func (s *Store) PruneAudit(ctx context.Context, before time.Time) error {
	_, err := s.db.ExecContext(ctx, s.q(`DELETE FROM audit_log WHERE at < ?`), unix(before))
	return err
}

// CheckResult is one liveness verdict to record (spec 8). The liveness
// package decides; the store only writes it down.
type CheckResult struct {
	Profile     *identity.Identity // refreshed profile when read
	Outcome     string             // alive | held | unlinked | dead
	DeadReason  string             // when Outcome is dead
	HostGone    bool               // host unreachable: grace runs from first sight
	GracePeriod time.Duration      // after this unreachable, dead/host_gone
}

// ClaimDue takes up to limit accounts whose last check is older than
// dueBefore and that no other node has claimed, marking them claimed for
// claimFor. Postgres nodes skip each other's rows (SKIP LOCKED, spec 8);
// sqlite is single-node and serializes on its one connection.
// jitter spreads due times: an account is due when last_check_at is older
// than dueBefore minus a per-account hash offset of up to jitter, so a
// whole host does not come due in the same minute every day.
func (s *Store) ClaimDue(ctx context.Context, dueBefore time.Time, jitter time.Duration, limit int, claimFor time.Duration) ([]Account, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := s.now()
	query := `SELECT ` + accountCols + ` FROM upstream_accounts
		WHERE last_check_at < ? AND claim_until < ? ORDER BY last_check_at LIMIT ?`
	if s.dialect == Postgres {
		query += ` FOR UPDATE SKIP LOCKED`
	}
	rows, err := tx.QueryContext(ctx, s.q(query), unix(dueBefore), unix(now), limit*4)
	if err != nil {
		return nil, err
	}
	var cands []Account
	for rows.Next() {
		a, err := s.scanAccount(rows, true)
		if err != nil {
			rows.Close()
			return nil, err
		}
		cands = append(cands, *a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []Account
	for _, a := range cands {
		if len(out) >= limit {
			break
		}
		if jitter > 0 && a.LastCheckAt.Add(jitterOffset(a.Host, a.ID, jitter)).After(dueBefore) {
			continue // not due yet for this account's offset
		}
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE upstream_accounts SET claim_until = ?
			WHERE host = ? AND upstream_id = ?`), unix(now.Add(claimFor)), a.Host, a.ID); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// jitterOffset is a stable per-account offset in [0, jitter).
func jitterOffset(host, id string, jitter time.Duration) time.Duration {
	h := fnv(host + "|" + id)
	return time.Duration(h % uint64(jitter))
}

func fnv(s string) uint64 {
	var h uint64 = 14695981039346656037
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

// ApplyCheck records one verdict and releases the claim. It returns the
// account as stored afterwards.
func (s *Store) ApplyCheck(ctx context.Context, host, id string, r CheckResult) (*Account, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var enc string
	var grace int64
	var profileJSON string
	err = tx.QueryRowContext(ctx, s.q(`SELECT token_enc, grace_since, profile FROM upstream_accounts
		WHERE host = ? AND upstream_id = ?`), host, id).Scan(&enc, &grace, &profileJSON)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	now := s.now()
	profile := profileJSON
	if r.Profile != nil {
		b, err := json.Marshal(*r.Profile)
		if err != nil {
			return nil, err
		}
		profile = string(b)
	}
	switch r.Outcome {
	case "alive":
		_, err = tx.ExecContext(ctx, s.q(`UPDATE upstream_accounts SET profile = ?, last_check_at = ?,
			last_ok_at = ?, fail_count = 0, grace_since = 0, dead_reason = '', dead_at = 0, claim_until = 0
			WHERE host = ? AND upstream_id = ?`), profile, unix(now), unix(now), host, id)
	case "held", "unlinked":
		// 429/5xx/connection failure, or the token is gone but the account
		// stands: not death (spec 8). Host unreachable starts the grace
		// clock; past the grace period it becomes host_gone.
		g := grace
		if r.HostGone && g == 0 {
			g = unix(now)
		}
		if r.HostGone && r.GracePeriod > 0 && now.Sub(fromUnix(g)) >= r.GracePeriod {
			_, err = tx.ExecContext(ctx, s.q(`UPDATE upstream_accounts SET last_check_at = ?,
				fail_count = fail_count + 1, grace_since = ?, dead_reason = 'host_gone', dead_at = ?, claim_until = 0
				WHERE host = ? AND upstream_id = ?`), unix(now), g, unix(now), host, id)
		} else {
			_, err = tx.ExecContext(ctx, s.q(`UPDATE upstream_accounts SET last_check_at = ?,
				fail_count = fail_count + 1, grace_since = ?, claim_until = 0
				WHERE host = ? AND upstream_id = ?`), unix(now), g, host, id)
		}
	case "dead":
		_, err = tx.ExecContext(ctx, s.q(`UPDATE upstream_accounts SET profile = ?, last_check_at = ?,
			dead_reason = ?, dead_at = ?, claim_until = 0
			WHERE host = ? AND upstream_id = ?`), profile, unix(now), r.DeadReason, unix(now), host, id)
	default:
		return nil, fmt.Errorf("store: unknown check outcome %q", r.Outcome)
	}
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return s.GetAccount(ctx, host, id, false)
}
