package account

import (
	"context"
	"errors"
	"log/slog"
	"strings"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/identity"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/matrixadmin"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/oidc"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/store"
)

// RegisterMatrix creates the person for a proven upstream account
// and links them to an existing Matrix account whose control was
// just proven by password (spec 11). It is the existing-account
// counterpart of loginNew: the person is new to the bridge, the
// Matrix account is not.
//
// The creation gates do not apply, for the same reason they do not
// apply to linking another account to an existing person (spec 6):
// the Matrix account already exists and was admitted by whatever
// policy the homeserver runs, and a young or bot-flagged upstream
// account moving in is indistinguishable from a legitimate one.
// Server policy and the unlink cooldown do apply.
//
// associate registers the downstream pre-approval for sub and
// confirms the homeserver accepted it (the admin room's reply). It
// runs before the person is created: if it fails or is refused —
// the account already has a committed OAuth session — nothing is
// recorded and the person can retry or decline, while creating
// first and failing after would leave a person whose next login
// silently grows a second Matrix account. An approval left behind
// by a creation that then fails is harmless: it names a sub only
// this bridge can issue, and it lapses within a day.
func (s *Service) RegisterMatrix(ctx context.Context, t oidc.Target, method string, id identity.Identity, matrixUserID string, associate func(sub string) error) (oidc.AuthResult, error) {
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
		// Already linked to someone (possibly this same Matrix
		// account through an earlier link): the ordinary login is
		// the way in, and re-linking here would overwrite.
		return oidc.AuthResult{}, &oidc.UserError{Msg: "このアカウントは既に紐づいています。そのままログインしてください。"}
	}
	if err := s.checkCooldown(ctx, id, ""); err != nil {
		return oidc.AuthResult{}, err
	}
	localpart, _, ok := strings.Cut(strings.TrimPrefix(matrixUserID, "@"), ":")
	if !ok || localpart == "" {
		return oidc.AuthResult{}, errors.New("account: not a Matrix user ID: " + matrixUserID)
	}
	holder, err := s.Store.PersonByMatrixIdentity(ctx, matrixUserID, localpart)
	if err != nil {
		return oidc.AuthResult{}, err
	}
	if holder != nil {
		// The person proved the Matrix password, so naming the
		// situation leaks nothing: this account already has a
		// Fediverse side, and the way in is that side's login.
		_ = s.Store.Audit(ctx, "matrix_link_refused", holder.Sub, id.Acct(), matrixUserID)
		return oidc.AuthResult{}, &oidc.UserError{Msg: "この Matrix アカウントには既に Fediverse アカウントが紐づいています。そちらでログインしてください。"}
	}
	sub := identity.Sub(s.SubKey, id.Host, id.ID)
	if associate != nil {
		if err := associate(sub); err != nil {
			slog.Warn("associate for existing Matrix account failed", "user", matrixUserID, "err", err)
			if errors.Is(err, matrixadmin.ErrCommandRefused) {
				_ = s.Store.Audit(ctx, "matrix_link_refused", "", id.Acct(), matrixUserID)
				return oidc.AuthResult{}, &oidc.UserError{Msg: "紐付けできませんでした。既に別の連携がある可能性があります。"}
			}
			_ = s.Store.Audit(ctx, "matrix_link_failed", "", id.Acct(), err.Error())
			return oidc.AuthResult{}, &oidc.UserError{Msg: "紐付けを登録できませんでした。少し時間をおいて、もう一度お試しください。"}
		}
	}
	person := store.Person{Sub: sub, Localpart: localpart, MatrixUserID: matrixUserID}
	stored, err := s.Store.CreatePerson(ctx, person, s.accountFrom(t, method, id))
	if err != nil {
		switch {
		case errors.Is(err, store.ErrMatrixTaken):
			return oidc.AuthResult{}, &oidc.UserError{Msg: "この Matrix アカウントには既に Fediverse アカウントが紐づいています。そちらでログインしてください。"}
		case errors.Is(err, store.ErrAcctConflict), errors.Is(err, store.ErrAccountTaken):
			return oidc.AuthResult{}, &oidc.UserError{Msg: "このアカウントではログインできません。管理者にお問い合わせください。"}
		}
		return oidc.AuthResult{}, err
	}
	s.clearCooldown(ctx, id.Host, id.ID)
	_ = s.Store.Audit(ctx, "person_created", sub, id.Acct(), "")
	_ = s.Store.Audit(ctx, "matrix_linked", sub, id.Acct(), matrixUserID)
	_ = s.Store.Audit(ctx, "login", sub, id.Acct(), "")
	created, err := s.Store.GetPerson(ctx, sub)
	if err != nil || created == nil {
		return oidc.AuthResult{}, errors.New("account: created person not found")
	}
	return oidc.AuthResult{Sub: sub, Identity: id, Localpart: stored,
		SessionGen: created.SessionGen}, nil
}
