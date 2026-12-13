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

// RegisterMatrix links a proven upstream account to an existing
// Matrix account whose control was just proven by password
// (spec 11). Two shapes share the entry:
//
//   - The Matrix account already belongs to a bridge person (it has
//     a Fediverse side): the proven account joins that person, the
//     same addition /account and the pending-link confirmation
//     make, with the Matrix password as the existing side's proof.
//     No associate is sent — the downstream link for that person's
//     sub already exists, and a fresh associate would be refused
//     for exactly that reason. The result carries that person's
//     sub and localpart, so the login lands on the same account.
//   - The Matrix account is new to the bridge (password only): a
//     person is created for it, localpart and Matrix user ID
//     recorded as they are.
//
// The creation gates do not apply in either shape, for the same
// reason they do not apply to linking another account to an
// existing person (spec 6): the Matrix account already exists and
// was admitted by whatever policy the homeserver runs, and a young
// or bot-flagged upstream account moving in is indistinguishable
// from a legitimate one. Server policy and the unlink cooldown do
// apply, with re-joining the person it was unlinked from exempt
// from the cooldown as usual.
//
// associate registers the downstream pre-approval for sub and
// confirms the homeserver accepted it (the admin room's reply). It
// runs only in the second shape, before the person is created: if
// it fails or is refused — the account already has a committed
// OAuth session the bridge does not know about — nothing is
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
	localpart, _, ok := strings.Cut(strings.TrimPrefix(matrixUserID, "@"), ":")
	if !ok || localpart == "" {
		return oidc.AuthResult{}, errors.New("account: not a Matrix user ID: " + matrixUserID)
	}
	holder, err := s.Store.PersonByMatrixIdentity(ctx, matrixUserID, localpart)
	if err != nil {
		return oidc.AuthResult{}, err
	}
	if holder != nil {
		return s.linkToMatrixHolder(ctx, t, method, id, matrixUserID, holder)
	}
	if err := s.checkCooldown(ctx, id, ""); err != nil {
		return oidc.AuthResult{}, err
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
			// Someone claimed this Matrix account between the
			// lookup and the creation. The password proof still
			// holds, so joining that person is the same request;
			// the associate approval just sent names a sub nobody
			// will issue and lapses on its own.
			holder, herr := s.Store.PersonByMatrixIdentity(ctx, matrixUserID, localpart)
			if herr == nil && holder != nil {
				return s.linkToMatrixHolder(ctx, t, method, id, matrixUserID, holder)
			}
			return oidc.AuthResult{}, &oidc.UserError{Msg: "この Matrix アカウントには既に別の連携があります。管理者にお問い合わせください。"}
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

// linkToMatrixHolder adds the proven account to the person a Matrix
// account already belongs to (spec 11). The match must not
// contradict itself: a recorded Matrix user ID naming a different
// account than the one just proven means the localpart alone
// matched, which is a collision, not the same account, and is
// refused. With no recorded ID, the localpart is the identity —
// the form a bridge-created account takes.
func (s *Service) linkToMatrixHolder(ctx context.Context, t oidc.Target, method string, id identity.Identity, matrixUserID string, holder *store.Person) (oidc.AuthResult, error) {
	if holder.MatrixUserID != "" && holder.MatrixUserID != matrixUserID {
		_ = s.Store.Audit(ctx, "matrix_link_refused", holder.Sub, id.Acct(), matrixUserID)
		return oidc.AuthResult{}, &oidc.UserError{Msg: "この Matrix アカウントには既に別の連携があります。管理者にお問い合わせください。"}
	}
	if err := s.Link(ctx, holder.Sub, t, method, id); err != nil {
		return oidc.AuthResult{}, err
	}
	_ = s.Store.Audit(ctx, "matrix_linked", holder.Sub, id.Acct(), matrixUserID)
	_ = s.Store.Audit(ctx, "login", holder.Sub, id.Acct(), "")
	claim, err := s.primaryIdentity(ctx, *holder, id)
	if err != nil {
		return oidc.AuthResult{}, err
	}
	return oidc.AuthResult{Sub: holder.Sub, Identity: claim, Localpart: holder.Localpart,
		SessionGen: holder.SessionGen}, nil
}
