// Package account is the DB-mode login path (M5): it finds or creates the
// person behind an upstream login, applies the abuse gates and host holds
// (spec 6), stores the upstream token encrypted and revokes the previous
// one (spec 3), and keeps persons and their bundled accounts (spec 5).
package account

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/gate"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/identity"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/oidc"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/store"
)

// Service implements oidc.Authenticator and oidc.AccountManager.
type Service struct {
	Store  *store.Store
	Gate   *gate.Gate
	SubKey []byte
	// Localpart makes the Matrix localpart for a new person (spec 11).
	Localpart func(id identity.Identity) string
	// Revoke gives an upstream token back. Best effort: failures are
	// logged and audited, never blocking (spec 3, 15).
	Revoke func(ctx context.Context, t oidc.Target, token string) error
	// OnDead and Matrix are the downstream action on death (spec 9).
	// Matrix nil (not configured) means no action is ever taken; the
	// default policy is none for every reason anyway.
	OnDead           OnDeadPolicy
	Matrix           Downstream
	MatrixServerName string
	// MatrixProtect lists Matrix user IDs never locked or logged out:
	// the admin token's own user and any other server admins (spec 9).
	MatrixProtect []string
	// UnlinkCooldown is how long an unlinked account may not create a
	// new person or link to a different person (spec 6). Zero disables
	// it, and no tombstone is kept. Re-linking to the same person is
	// exempt; withdrawal sets no cooldown.
	UnlinkCooldown time.Duration
	// Now is for tests; the store has its own clock for the timestamps
	// it writes, and tests set both to the same time.
	Now func() time.Time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// checkCooldown applies the unlink cooldown (spec 6) to an account
// about to create a person (exemptSub empty) or link to exemptSub.
// The creation gates themselves apply only once, at person creation;
// this cooldown is the one check that also covers linking, because an
// account hopping between people is exactly what it exists to slow
// down. Linking back to the person it was unlinked from is exempt:
// undoing a mistaken unlink must not wait a week.
func (s *Service) checkCooldown(ctx context.Context, id identity.Identity, exemptSub string) error {
	if s.UnlinkCooldown <= 0 {
		return nil
	}
	now := s.now()
	// Expired tombstones are pruned opportunistically here; there is
	// no sweeper, and an expired tombstone blocks nothing either way.
	if err := s.Store.PruneUnlinked(ctx, now.Add(-s.UnlinkCooldown)); err != nil {
		return err
	}
	tomb, err := s.Store.GetUnlinked(ctx, identity.UnlinkedHash(s.SubKey, id.Host, id.ID))
	if err != nil || tomb == nil {
		return err
	}
	if exemptSub != "" && tomb.FormerSub == exemptSub {
		return nil
	}
	if now.Before(tomb.UnlinkedAt.Add(s.UnlinkCooldown)) {
		_ = s.Store.Audit(ctx, "cooldown_refused", exemptSub, id.Acct(), "")
		return &oidc.UserError{Msg: "このアカウントは最近外されたため、しばらくは新規登録や別の利用者への追加ができません。時間をおいてお試しください。"}
	}
	return nil
}

// clearCooldown drops an account's tombstone once it is linked again,
// so a later withdrawal of its (new) person cannot inherit a stale
// cooldown: withdrawal sets none (spec 6).
func (s *Service) clearCooldown(ctx context.Context, host, id string) {
	if err := s.Store.DeleteUnlinked(ctx, identity.UnlinkedHash(s.SubKey, host, id)); err != nil {
		slog.Warn("clearing unlink tombstone failed", "host", host, "err", err)
	}
}

// apiHostOf is where the API for this account lives, or "" when it is the
// canonical host itself. The provider settles it when the canonical host
// is determined (Mastodon LOCAL_DOMAIN vs WEB_DOMAIN); the fallback here
// covers a target that still names the server in Host.
func apiHostOf(t oidc.Target, canonicalHost string) string {
	if t.APIHost != "" {
		if t.APIHost == canonicalHost {
			return ""
		}
		return t.APIHost
	}
	if t.Host != "" && t.Host != canonicalHost {
		return t.Host
	}
	return ""
}

func (s *Service) accountFrom(t oidc.Target, method string, id identity.Identity) store.Account {
	prof := id
	prof.Token = ""
	return store.Account{
		Host: id.Host, ID: id.ID, Acct: id.Acct(), Username: id.Username,
		Software: id.Software, Method: method, APIHost: apiHostOf(t, id.Host),
		AuthURL: t.AuthURL, TokenURL: t.TokenURL, Profile: prof, Token: id.Token,
	}
}

func targetOf(a store.Account) oidc.Target {
	return oidc.Target{Method: a.Method, Host: a.Host, APIHost: a.APIHost, AuthURL: a.AuthURL, TokenURL: a.TokenURL}
}

// revokeOld gives a stored token back. apiHost, when known from the login
// that just happened, repairs rows stored before api_host was recorded:
// the old token lives on the API host, not the canonical domain.
func (s *Service) revokeOld(ctx context.Context, old store.Account, newToken, apiHost string) {
	if old.Token == "" || old.Token == newToken || s.Revoke == nil {
		return
	}
	if old.APIHost == "" {
		old.APIHost = apiHost
	}
	if err := s.Revoke(ctx, targetOf(old), old.Token); err != nil {
		slog.Warn("upstream revoke of previous token failed", "acct", old.Acct, "err", err)
		_ = s.Store.Audit(ctx, "revoke_failed", old.PersonSub, old.Acct, err.Error())
	}
}

// acctConflict checks spec 4: a known acct (letter case folded) with a
// different internal ID is a different person (domain re-registration). Refuse and tell the admin
// through the log and audit trail.
func (s *Service) acctConflict(ctx context.Context, id identity.Identity) error {
	known, err := s.Store.AccountByAcct(ctx, id.Acct())
	if err != nil {
		return err
	}
	if known != nil && known.ID != id.ID {
		slog.Warn("acct known with different internal id; refusing (possible domain re-registration)",
			"acct", id.Acct(), "known_id", known.ID, "new_id", id.ID)
		_ = s.Store.Audit(ctx, "acct_conflict", known.PersonSub, id.Acct(), "internal id changed")
		return &oidc.UserError{Msg: "このアカウントではログインできません。管理者にお問い合わせください。"}
	}
	return nil
}

// Login finds or creates the person for one upstream login. With
// allowCreate false, a login that would create a person returns
// NeedsConfirm instead (after the creation checks, consuming none of
// them), so the provider can ask "既存のアカウントはありませんか？"
// before a second Matrix account appears by accident (spec 5).
func (s *Service) Login(ctx context.Context, t oidc.Target, method string, id identity.Identity, allowCreate bool) (oidc.AuthResult, error) {
	if err := s.Gate.HostAllowed(id.Host); err != nil {
		return oidc.AuthResult{}, err
	}
	if err := s.acctConflict(ctx, id); err != nil {
		return oidc.AuthResult{}, err
	}
	existing, err := s.Store.GetAccount(ctx, id.Host, id.ID, true)
	if err != nil {
		return oidc.AuthResult{}, err
	}
	if existing != nil {
		return s.loginExisting(ctx, t, method, id, *existing)
	}
	return s.loginNew(ctx, t, method, id, allowCreate)
}

func (s *Service) loginExisting(ctx context.Context, t oidc.Target, method string, id identity.Identity, existing store.Account) (oidc.AuthResult, error) {
	person, err := s.Store.GetPerson(ctx, existing.PersonSub)
	if err != nil {
		return oidc.AuthResult{}, err
	}
	if person == nil {
		return oidc.AuthResult{}, errors.New("account: account without person")
	}
	if _, err := s.Store.RefreshLogin(ctx, s.accountFrom(t, method, id)); err != nil {
		return oidc.AuthResult{}, err
	}
	s.revokeOld(ctx, existing, id.Token, apiHostOf(t, id.Host))
	_ = s.Store.Audit(ctx, "login", person.Sub, id.Acct(), "")
	if err := s.RecomputeState(ctx, person.Sub); err != nil {
		return oidc.AuthResult{}, err
	}
	claim, err := s.primaryIdentity(ctx, *person, id)
	if err != nil {
		return oidc.AuthResult{}, err
	}
	return oidc.AuthResult{Sub: person.Sub, Identity: claim, Localpart: person.Localpart,
		SessionGen: person.SessionGen}, nil
}

func (s *Service) loginNew(ctx context.Context, t oidc.Target, method string, id identity.Identity, allowCreate bool) (oidc.AuthResult, error) {
	// The unlink cooldown first: a refused creation must not consume
	// an admin's host approval or a creation-rate slot (spec 6).
	if err := s.checkCooldown(ctx, id, ""); err != nil {
		return oidc.AuthResult{}, err
	}
	held, approved, err := s.Store.HoldInfo(ctx, id.Host)
	if err != nil {
		return oidc.AuthResult{}, err
	}
	if held {
		return oidc.AuthResult{}, &oidc.UserError{Msg: "このサーバーからの新規登録は現在保留中です。管理者の承認をお待ちください。"}
	}
	// The sub formula is the stateless one, so moving modes keeps the
	// downstream link (spec 4).
	sub := identity.Sub(s.SubKey, id.Host, id.ID)
	if !allowCreate {
		// Confirmation prompt first (spec 5): every refusal that can
		// be decided now is decided now, but nothing is consumed --
		// not the admin approval, not a creation-rate slot -- so
		// declining costs the person and the host nothing. The
		// confirming call re-runs all of it for real.
		if err := s.Gate.Peek(ctx, id, sub); err != nil {
			var rate *gate.RateError
			if errors.As(err, &rate) && !rate.PerHost {
				return oidc.AuthResult{}, &oidc.UserError{Msg: rate.Msg}
			}
			if errors.As(err, &rate) {
				// Per-host window full: hold now, as the creating
				// call would, rather than prompting for a
				// registration that cannot proceed.
				if herr := s.Store.HoldHost(ctx, id.Host, "per-host creation rate exceeded"); herr != nil {
					slog.Warn("hold host failed", "host", id.Host, "err", herr)
				} else {
					slog.Warn("host held for admin approval", "host", id.Host)
					_ = s.Store.Audit(ctx, "host_held", "", id.Acct(), "per-host creation rate exceeded")
				}
				return oidc.AuthResult{}, &oidc.UserError{Msg: "このサーバーからの新規登録が混み合ったため保留しました。管理者の承認後にログインできます。"}
			}
			return oidc.AuthResult{}, err
		}
		return oidc.AuthResult{NeedsConfirm: true}, nil
	}
	if approved {
		// Admin approval consumed: fresh creation window for this host.
		s.Gate.ResetHost(id.Host)
		_ = s.Store.ClearHold(ctx, id.Host)
		_ = s.Store.Audit(ctx, "host_approved", "", id.Acct(), "")
	}
	if err := s.Gate.Check(ctx, id, sub, true); err != nil {
		var rate *gate.RateError
		if errors.As(err, &rate) && rate.PerHost {
			// Automatic hold until an admin approves (spec 6).
			if herr := s.Store.HoldHost(ctx, id.Host, "per-host creation rate exceeded"); herr != nil {
				slog.Warn("hold host failed", "host", id.Host, "err", herr)
			} else {
				slog.Warn("host held for admin approval", "host", id.Host)
				_ = s.Store.Audit(ctx, "host_held", "", id.Acct(), "per-host creation rate exceeded")
			}
			return oidc.AuthResult{}, &oidc.UserError{Msg: "このサーバーからの新規登録が混み合ったため保留しました。管理者の承認後にログインできます。"}
		}
		if errors.As(err, &rate) {
			return oidc.AuthResult{}, &oidc.UserError{Msg: rate.Msg}
		}
		return oidc.AuthResult{}, err
	}
	person := store.Person{Sub: sub, Localpart: s.Localpart(id)}
	localpart, err := s.Store.CreatePerson(ctx, person, s.accountFrom(t, method, id))
	if err != nil {
		if errors.Is(err, store.ErrAcctConflict) || errors.Is(err, store.ErrAccountTaken) {
			return oidc.AuthResult{}, &oidc.UserError{Msg: "このアカウントではログインできません。管理者にお問い合わせください。"}
		}
		return oidc.AuthResult{}, err
	}
	if localpart != person.Localpart {
		// Another person already held the templated localpart; the
		// store appended a suffix so the two do not share a Matrix
		// account (spec 11).
		slog.Info("localpart collision; suffixed", "acct", id.Acct(),
			"wanted", person.Localpart, "localpart", localpart)
	}
	s.clearCooldown(ctx, id.Host, id.ID)
	_ = s.Store.Audit(ctx, "person_created", sub, id.Acct(), "")
	_ = s.Store.Audit(ctx, "login", sub, id.Acct(), "")
	// Read the generation back: after a withdrawal tombstone it is past
	// the generation sessions were issued under before withdrawal, so
	// those sessions stay invalid for the re-registered person (spec 5).
	created, err := s.Store.GetPerson(ctx, sub)
	if err != nil || created == nil {
		return oidc.AuthResult{}, errors.New("account: created person not found")
	}
	return oidc.AuthResult{Sub: sub, Identity: id, Localpart: localpart,
		SessionGen: created.SessionGen}, nil
}

// primaryIdentity is the identity claims are made from: the primary
// account's latest profile. When the login just refreshed the primary,
// the fresh identity is used.
func (s *Service) primaryIdentity(ctx context.Context, person store.Person, fresh identity.Identity) (identity.Identity, error) {
	if person.PrimaryHost == fresh.Host && person.PrimaryID == fresh.ID {
		return fresh, nil
	}
	primary, err := s.Store.GetAccount(ctx, person.PrimaryHost, person.PrimaryID, false)
	if err != nil {
		return identity.Identity{}, err
	}
	if primary == nil {
		return fresh, nil
	}
	return primary.Profile, nil
}

// SessionValid says whether a bridge session issued under gen is still
// the person's current generation (spec 5). The person must still
// exist: a session for a withdrawn person is invalid at once, and
// after re-registration the generation has moved past it.
func (s *Service) SessionValid(ctx context.Context, sub string, gen int64) (bool, error) {
	person, err := s.Store.GetPerson(ctx, sub)
	if err != nil {
		return false, err
	}
	return person != nil && gen > 0 && person.SessionGen == gen, nil
}

// discardToken gives back an upstream token the bridge is not keeping:
// a refused re-authentication must not leave a live token behind.
func (s *Service) discardToken(ctx context.Context, t oidc.Target, id identity.Identity) {
	if id.Token == "" || s.Revoke == nil {
		return
	}
	if err := s.Revoke(ctx, t, id.Token); err != nil {
		slog.Warn("upstream revoke of discarded token failed", "acct", id.Acct(), "err", err)
		_ = s.Store.Audit(ctx, "revoke_failed", "", id.Acct(), err.Error())
	}
}

// Reauth is the step-up proof for account management (spec 5). The
// account just proven upstream must already be linked to the person:
// authenticating as someone else proves nothing about this person, so
// it is refused and its token given back. On success the stored token
// rotates like a login (the person did just log in upstream) and the
// current session generation is returned for the reissued session.
func (s *Service) Reauth(ctx context.Context, sub string, t oidc.Target, method string, id identity.Identity) (int64, error) {
	if err := s.Gate.HostAllowed(id.Host); err != nil {
		s.discardToken(ctx, t, id)
		return 0, err
	}
	person, err := s.Store.GetPerson(ctx, sub)
	if err != nil {
		s.discardToken(ctx, t, id)
		return 0, err
	}
	existing, err := s.Store.GetAccount(ctx, id.Host, id.ID, true)
	if err != nil {
		s.discardToken(ctx, t, id)
		return 0, err
	}
	if person == nil || existing == nil || existing.PersonSub != sub {
		s.discardToken(ctx, t, id)
		_ = s.Store.Audit(ctx, "reauth_refused", sub, id.Acct(), "")
		return 0, &oidc.UserError{Msg: "紐づいているアカウントで本人確認してください。"}
	}
	if _, err := s.Store.RefreshLogin(ctx, s.accountFrom(t, method, id)); err != nil {
		s.discardToken(ctx, t, id)
		return 0, err
	}
	s.revokeOld(ctx, *existing, id.Token, apiHostOf(t, id.Host))
	_ = s.Store.Audit(ctx, "reauth", sub, id.Acct(), "")
	if err := s.RecomputeState(ctx, sub); err != nil {
		return 0, err
	}
	return person.SessionGen, nil
}

// Link adds an upstream account to a person (spec 5). The caller (the
// provider) has already proven both the bridge session (fresh enough
// for linking) and the upstream login. The creation gates (bot flag,
// account age, creation rate, host hold) apply once, when a person is
// created, and do not apply to linking: a legitimate move to a new
// account is indistinguishable from an abusive one, and the bridge
// does not guarantee upstream account quality (spec 6). What does
// apply is the server policy and the unlink cooldown, with re-linking
// to the same person exempt from the cooldown.
func (s *Service) Link(ctx context.Context, sub string, t oidc.Target, method string, id identity.Identity) error {
	if err := s.Gate.HostAllowed(id.Host); err != nil {
		return err
	}
	if err := s.acctConflict(ctx, id); err != nil {
		return err
	}
	person, err := s.Store.GetPerson(ctx, sub)
	if err != nil {
		return err
	}
	if person == nil {
		return &oidc.UserError{Msg: "ブリッジへのログインが切れました。ログインし直してから追加してください。"}
	}
	existing, err := s.Store.GetAccount(ctx, id.Host, id.ID, true)
	if err != nil {
		return err
	}
	if existing == nil || existing.PersonSub != sub {
		// Not already this person's account: the cooldown applies,
		// unless it was unlinked from this same person.
		if err := s.checkCooldown(ctx, id, sub); err != nil {
			return err
		}
	}
	if _, err := s.Store.LinkAccount(ctx, sub, s.accountFrom(t, method, id)); err != nil {
		switch {
		case errors.Is(err, store.ErrAccountTaken):
			return &oidc.UserError{Msg: "このアカウントは既に別の利用者に紐づいています。"}
		case errors.Is(err, store.ErrAcctConflict):
			return &oidc.UserError{Msg: "このアカウントは追加できません。管理者にお問い合わせください。"}
		}
		return err
	}
	if existing != nil {
		s.revokeOld(ctx, *existing, id.Token, apiHostOf(t, id.Host))
	}
	s.clearCooldown(ctx, id.Host, id.ID)
	_ = s.Store.Audit(ctx, "link", sub, id.Acct(), "")
	return s.RecomputeState(ctx, sub)
}

// Accounts lists a person's linked accounts for the account page.
func (s *Service) Accounts(ctx context.Context, sub string) ([]oidc.AccountInfo, error) {
	person, err := s.Store.GetPerson(ctx, sub)
	if err != nil || person == nil {
		return nil, err
	}
	accts, err := s.Store.PersonAccounts(ctx, sub, false)
	if err != nil {
		return nil, err
	}
	out := make([]oidc.AccountInfo, len(accts))
	for i, a := range accts {
		out[i] = oidc.AccountInfo{
			Host: a.Host, ID: a.ID, Acct: a.Acct, Software: a.Software,
			Primary: a.Host == person.PrimaryHost && a.ID == person.PrimaryID,
			Dead:    a.DeadReason,
		}
	}
	return out, nil
}

// Unlink removes one account and revokes its token (spec 5). The last
// account cannot be removed; withdrawal is the way out. Unless the
// cooldown is disabled, a tombstone is left so the account cannot
// immediately create a new person or join a different one (spec 6);
// linking it back to this person stays possible at once.
func (s *Service) Unlink(ctx context.Context, sub, host, id string) error {
	existing, err := s.Store.GetAccount(ctx, host, id, true)
	if err != nil {
		return err
	}
	if existing == nil || existing.PersonSub != sub {
		return store.ErrNotFound
	}
	tombstoneHash := ""
	if s.UnlinkCooldown > 0 {
		tombstoneHash = identity.UnlinkedHash(s.SubKey, host, id)
	}
	if err := s.Store.Unlink(ctx, sub, host, id, tombstoneHash); err != nil {
		if errors.Is(err, store.ErrLastAccount) {
			return &oidc.UserError{Msg: "最後のアカウントは外せません。退会する場合は下の退会を使ってください。"}
		}
		return err
	}
	if tombstoneHash == "" {
		// Cooldown disabled: keep nothing, including a tombstone an
		// earlier configuration left behind.
		s.clearCooldown(ctx, host, id)
	}
	s.revokeOld(ctx, *existing, "", "")
	_ = s.Store.Audit(ctx, "unlink", sub, existing.Acct, "")
	return s.RecomputeState(ctx, sub)
}

// SetPrimary changes the primary account. The localpart does not move.
func (s *Service) SetPrimary(ctx context.Context, sub, host, id string) error {
	if err := s.Store.SetPrimary(ctx, sub, host, id); err != nil {
		return err
	}
	_ = s.Store.Audit(ctx, "primary_changed", sub, "", host)
	return nil
}

// Withdraw deletes the person and revokes every upstream token (spec 5).
// A lock the bridge itself set comes off: the bridge no longer manages
// the account, and leaving its own lock behind would strand it. The
// unlock is best effort and never blocks withdrawal. Withdrawal sets
// no unlink cooldown (spec 6): it is a different intent from unlinking
// one account, so the accounts may register again at once. The
// session-generation tombstone does stay (spec 5).
func (s *Service) Withdraw(ctx context.Context, sub string) error {
	person, err := s.Store.GetPerson(ctx, sub)
	if err != nil {
		return err
	}
	// Drop any cooldown tombstones for the accounts still linked, so a
	// stale one cannot turn withdrawal into a cooldown after all.
	linked, err := s.Store.PersonAccounts(ctx, sub, false)
	if err != nil {
		return err
	}
	for _, a := range linked {
		if err := s.Store.DeleteUnlinked(ctx, identity.UnlinkedHash(s.SubKey, a.Host, a.ID)); err != nil {
			return err
		}
	}
	accts, err := s.Store.DeletePerson(ctx, sub)
	if err != nil {
		return err
	}
	for _, a := range accts {
		s.revokeOld(ctx, a, "", "")
	}
	if person != nil && person.MatrixLocked && s.Matrix != nil {
		if userID := s.matrixUserID(*person); userID != "" {
			if err := s.Matrix.SetLocked(ctx, userID, false); err != nil {
				slog.Warn("withdraw: unlocking Matrix account failed", "user", userID, "err", err)
				_ = s.Store.Audit(ctx, "matrix_unlock_failed", sub, "", err.Error())
			} else {
				_ = s.Store.Audit(ctx, "matrix_unlocked", sub, "", userID+" withdraw")
			}
		}
	}
	_ = s.Store.Audit(ctx, "withdraw", sub, "", "")
	return nil
}

// RecomputeState records whether the person still has a living account on
// an allowed host (spec 5 validity), then brings the Matrix side in
// line with that state under the on_dead policy (spec 9): lock or log
// out on death, unlock when an upstream revives. With the default none
// the Matrix side is not touched.
func (s *Service) RecomputeState(ctx context.Context, sub string) error {
	accts, err := s.Store.PersonAccounts(ctx, sub, false)
	if err != nil {
		return err
	}
	state := "dead"
	for _, a := range accts {
		if a.Alive() && s.Gate.HostAllowed(a.Host) == nil {
			state = "active"
			break
		}
	}
	if err := s.Store.SetPersonState(ctx, sub, state); err != nil {
		return err
	}
	person, err := s.Store.GetPerson(ctx, sub)
	if err != nil || person == nil {
		return err
	}
	return s.reconcileDownstream(ctx, *person, accts, state)
}
