package account

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/matrixadmin"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/store"
)

// OnDeadPolicy is the [on_dead] setting (spec 9): per death reason,
// "none" (default), "lock" or "logout".
type OnDeadPolicy struct {
	Suspended string
	Deleted   string // memorial counts here too
	HostGone  string
}

func (p OnDeadPolicy) action(reason string) string {
	var a string
	switch reason {
	case "suspended":
		a = p.Suspended
	case "deleted", "memorial":
		a = p.Deleted
	case "host_gone":
		a = p.HostGone
	}
	if a == "" {
		return "none"
	}
	return a
}

// Downstream is the Matrix admin API surface on_dead uses. The real
// implementation is matrixadmin.Client.
type Downstream interface {
	SetLocked(ctx context.Context, userID string, locked bool) error
	IsAdmin(ctx context.Context, userID string) (admin, known bool, err error)
	LogoutAll(ctx context.Context, userID string) (int, error)
}

// matrixUserID is the account on_dead acts on: the one the admin CLI
// recorded, else @localpart:server_name, which is the account a bridge
// login creates. Empty when neither is known.
func (s *Service) matrixUserID(p store.Person) string {
	if p.MatrixUserID != "" {
		return p.MatrixUserID
	}
	if s.MatrixServerName == "" {
		return ""
	}
	return "@" + p.Localpart + ":" + s.MatrixServerName
}

func (s *Service) protected(userID string) bool {
	for _, id := range s.MatrixProtect {
		if id == userID {
			return true
		}
	}
	return false
}

// reconcileDownstream brings the Matrix side in line with the person's
// state (spec 9). It is desired-state, not edge-triggered: a failed
// call leaves the record unchanged and the next recompute (liveness,
// login, link, the hourly sweep) tries again. With the default none
// everywhere and no lock of ours in force it touches nothing at all.
func (s *Service) reconcileDownstream(ctx context.Context, p store.Person, accts []store.Account, state string) error {
	if s.Matrix == nil {
		if p.MatrixLocked {
			slog.Warn("person is locked on Matrix by the bridge but no matrix admin API is configured; cannot unlock",
				"sub", p.Sub)
		}
		return nil
	}
	userID := s.matrixUserID(p)
	if state == "active" {
		if !p.MatrixLogoutAt.IsZero() {
			// The death ended; a later death logs out again.
			if err := s.Store.SetMatrixLogout(ctx, p.Sub, time.Time{}); err != nil {
				return err
			}
		}
		if p.MatrixLocked {
			return s.unlock(ctx, p, userID, "upstream alive again")
		}
		return nil
	}
	// Dead: the strongest action among the death reasons wins, so a
	// suspended account configured lock is not weakened by a second
	// account whose reason is configured logout or none.
	action, reason := "none", ""
	for _, a := range accts {
		if a.DeadReason == "" {
			continue // alive but on a denied host: no on_dead reason
		}
		switch act := s.OnDead.action(a.DeadReason); {
		case act == "lock":
			action, reason = act, a.DeadReason
		case act == "logout" && action != "lock":
			action, reason = act, a.DeadReason
		}
	}
	switch action {
	case "lock":
		if p.MatrixLocked {
			return nil
		}
		return s.lock(ctx, p, userID, reason)
	case "logout":
		if p.MatrixLocked {
			// A lock of ours is already in force and is the stronger
			// state; unlocking just to log out would hand the account
			// back. It comes off when the upstream revives.
			return nil
		}
		if !p.MatrixLogoutAt.IsZero() {
			return nil // already done for this death
		}
		return s.logout(ctx, p, userID, reason)
	default: // none: existing sessions are not touched (spec 9)
		if p.MatrixLocked {
			// The lock is ours and the policy no longer wants it
			// (setting changed); take our own lock off.
			return s.unlock(ctx, p, userID, "on_dead is none")
		}
		return nil
	}
}

// guard refuses to act on a protected or server-admin account (spec 9).
// It returns true when the action must be skipped. An admin check that
// fails for another reason is an error: fail closed and retry later
// rather than lock someone who might be an admin.
func (s *Service) guard(ctx context.Context, userID string) (skip bool, err error) {
	if s.protected(userID) {
		slog.Warn("on_dead: skipping protected Matrix account", "user", userID)
		return true, nil
	}
	admin, known, err := s.Matrix.IsAdmin(ctx, userID)
	if err != nil {
		return false, err
	}
	if known && admin {
		slog.Warn("on_dead: skipping server-admin Matrix account", "user", userID)
		return true, nil
	}
	return false, nil
}

func (s *Service) lock(ctx context.Context, p store.Person, userID, reason string) error {
	if userID == "" {
		return errors.New("account: on_dead lock but no Matrix user ID known (set matrix.server_name or use set-matrix-user)")
	}
	skip, err := s.guard(ctx, userID)
	if err != nil || skip {
		return err
	}
	if err := s.Matrix.SetLocked(ctx, userID, true); err != nil {
		if matrixadmin.NotFound(err) {
			// No such Matrix account (never logged in downstream):
			// nothing to lock. Record it as done so the sweep does
			// not retry forever; set-matrix-user clears the record
			// if an account is linked later.
			slog.Info("on_dead: Matrix account does not exist, nothing to lock", "user", userID)
			_ = s.Store.Audit(ctx, "matrix_lock_skipped", p.Sub, "", userID+" not found")
			return s.Store.SetMatrixLocked(ctx, p.Sub, true)
		}
		_ = s.Store.Audit(ctx, "matrix_lock_failed", p.Sub, "", reason+": "+err.Error())
		return err
	}
	if err := s.Store.SetMatrixLocked(ctx, p.Sub, true); err != nil {
		return err
	}
	slog.Info("on_dead: locked Matrix account", "user", userID, "reason", reason)
	return s.Store.Audit(ctx, "matrix_locked", p.Sub, "", userID+" "+reason)
}

func (s *Service) unlock(ctx context.Context, p store.Person, userID, why string) error {
	if userID == "" {
		return errors.New("account: bridge locked a Matrix account but no Matrix user ID is known now")
	}
	if err := s.Matrix.SetLocked(ctx, userID, false); err != nil {
		if matrixadmin.NotFound(err) {
			_ = s.Store.Audit(ctx, "matrix_unlock_skipped", p.Sub, "", userID+" not found")
			return s.Store.SetMatrixLocked(ctx, p.Sub, false)
		}
		_ = s.Store.Audit(ctx, "matrix_unlock_failed", p.Sub, "", err.Error())
		return err
	}
	if err := s.Store.SetMatrixLocked(ctx, p.Sub, false); err != nil {
		return err
	}
	slog.Info("on_dead: unlocked Matrix account", "user", userID, "why", why)
	return s.Store.Audit(ctx, "matrix_unlocked", p.Sub, "", userID+" "+why)
}

func (s *Service) logout(ctx context.Context, p store.Person, userID, reason string) error {
	if userID == "" {
		return errors.New("account: on_dead logout but no Matrix user ID known (set matrix.server_name or use set-matrix-user)")
	}
	skip, err := s.guard(ctx, userID)
	if err != nil || skip {
		return err
	}
	n, err := s.Matrix.LogoutAll(ctx, userID)
	if err != nil {
		if matrixadmin.NotFound(err) {
			slog.Info("on_dead: Matrix account does not exist, nothing to log out", "user", userID)
			_ = s.Store.Audit(ctx, "matrix_logout_skipped", p.Sub, "", userID+" not found")
			return s.Store.SetMatrixLogout(ctx, p.Sub, time.Now())
		}
		_ = s.Store.Audit(ctx, "matrix_logout_failed", p.Sub, "", reason+": "+err.Error())
		return err
	}
	if err := s.Store.SetMatrixLogout(ctx, p.Sub, time.Now()); err != nil {
		return err
	}
	slog.Info("on_dead: logged out every Matrix device", "user", userID, "devices", n, "reason", reason)
	return s.Store.Audit(ctx, "matrix_logout", p.Sub, "", userID+" "+reason)
}

// ReconcileAll recomputes every person, so a policy change, a missed
// call or a Matrix outage heals without waiting for each account's next
// liveness check. One person's failure does not stop the rest.
func (s *Service) ReconcileAll(ctx context.Context) error {
	persons, err := s.Store.ListPersons(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range persons {
		if err := s.RecomputeState(ctx, p.Sub); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
