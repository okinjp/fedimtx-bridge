package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/config"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/store"
)

// The admin CLI (spec 11, 12) works directly on the database, so it
// needs a DB mode and the same config file as serve. It never prints
// upstream tokens or the Matrix admin token.

type adminEnv struct {
	cfg *config.Config
	st  *store.Store
}

func openAdmin(configPath string) (*adminEnv, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}
	if cfg.Server.Mode == config.ModeStateless {
		return nil, errors.New("admin commands need a DB mode (sqlite or postgres); stateless keeps no records to look up")
	}
	key, err := config.ReadSymmetricKey(cfg.Keys.UpstreamKeyFile)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	var st *store.Store
	switch cfg.Server.Mode {
	case config.ModeSQLite:
		st, err = store.OpenSQLite(ctx, cfg.Database.Path, key)
	case config.ModePostgres:
		b, rerr := os.ReadFile(cfg.Database.DSNFile)
		if rerr != nil {
			return nil, rerr
		}
		st, err = store.OpenPostgres(ctx, strings.TrimSpace(string(b)), key)
	}
	if err != nil {
		return nil, err
	}
	return &adminEnv{cfg: cfg, st: st}, nil
}

// parseAcct accepts @user@host or user@host and returns user@host with a
// lower-case host, the form accounts are stored under.
func parseAcct(s string) (string, error) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "@")
	user, host, ok := strings.Cut(s, "@")
	if !ok || user == "" || host == "" || strings.Contains(host, "@") {
		return "", fmt.Errorf("%q is not an acct (@user@host)", s)
	}
	return user + "@" + strings.ToLower(host), nil
}

// personFor resolves an acct to its account and person.
func (e *adminEnv) personFor(ctx context.Context, acctArg string) (*store.Account, *store.Person, error) {
	acct, err := parseAcct(acctArg)
	if err != nil {
		return nil, nil, err
	}
	a, err := e.st.AccountByAcctFold(ctx, acct)
	if err != nil {
		return nil, nil, err
	}
	if a == nil {
		return nil, nil, fmt.Errorf("no account known for @%s (they have not logged in through the bridge yet)", acct)
	}
	p, err := e.st.GetPerson(ctx, a.PersonSub)
	if err != nil || p == nil {
		return nil, nil, fmt.Errorf("account @%s has no person record", acct)
	}
	return a, p, nil
}

// matrixUserID mirrors account.Service: recorded ID, else the localpart
// form when the server name is configured.
func (e *adminEnv) matrixUserID(p *store.Person) string {
	if p.MatrixUserID != "" {
		return p.MatrixUserID
	}
	if e.cfg.Matrix.ServerName == "" {
		return ""
	}
	return "@" + p.Localpart + ":" + e.cfg.Matrix.ServerName
}

func admin(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	configPath := fs.String("config", "/etc/fedimtx-bridge/config.toml", "configuration file")
	clientID := fs.String("client", "", "downstream client id for the associate line (whois; default: the only configured client)")
	// Flags may come after the positional arguments too.
	var positional []string
	rest := args
	for len(rest) > 0 {
		fs.Parse(rest)
		rest = fs.Args()
		if len(rest) > 0 {
			positional = append(positional, rest[0])
			rest = rest[1:]
		}
	}
	e, err := openAdmin(*configPath)
	if err != nil {
		return err
	}
	defer e.st.Close()
	ctx := context.Background()
	switch cmd {
	case "whois":
		return e.whois(ctx, positional, *clientID)
	case "held":
		return e.held(ctx, positional)
	case "set-matrix-user":
		return e.setMatrixUser(ctx, positional)
	case "unlock":
		return e.unlock(ctx, positional)
	case "revoke-sessions":
		return e.revokeSessions(ctx, positional)
	}
	return fmt.Errorf("unknown admin command %q", cmd)
}

// whois prints the sub for an acct and the associate line ready to paste
// into the Tuwunel admin room (spec 11). A second argument names the
// existing Matrix account to link; without it the line uses the
// localpart form a bridge login would create.
func (e *adminEnv) whois(ctx context.Context, args []string, clientID string) error {
	if len(args) < 1 || len(args) > 2 {
		return errors.New("usage: fedimtx-bridge whois [-config path] [-client id] @user@host [@existing:server]")
	}
	a, p, err := e.personFor(ctx, args[0])
	if err != nil {
		return err
	}
	accts, err := e.st.PersonAccounts(ctx, p.Sub, false)
	if err != nil {
		return err
	}
	fmt.Printf("acct: @%s\n", a.Acct)
	fmt.Printf("sub: %s\n", p.Sub)
	fmt.Printf("state: %s\n", p.State)
	fmt.Printf("localpart: %s\n", p.Localpart)
	fmt.Printf("session generation: %d\n", p.SessionGen)
	if id := e.matrixUserID(p); id != "" {
		note := ""
		if p.MatrixUserID == "" {
			note = " (from localpart; set-matrix-user records a different one)"
		}
		fmt.Printf("matrix user: %s%s\n", id, note)
	}
	if p.MatrixLocked {
		fmt.Printf("matrix locked by bridge: since %s\n", p.MatrixLockedAt.Format(time.RFC3339))
	}
	if !p.MatrixLogoutAt.IsZero() {
		fmt.Printf("matrix devices logged out by bridge: %s\n", p.MatrixLogoutAt.Format(time.RFC3339))
	}
	fmt.Println("accounts:")
	for _, ac := range accts {
		marks := ""
		if ac.Host == p.PrimaryHost && ac.ID == p.PrimaryID {
			marks += " primary"
		}
		if ac.DeadReason != "" {
			marks += " dead:" + ac.DeadReason
		}
		fmt.Printf("  @%s (%s)%s\n", ac.Acct, ac.Software, marks)
	}
	if clientID == "" {
		if len(e.cfg.Clients) != 1 {
			return fmt.Errorf("several clients configured; pass -client <id> for the associate line")
		}
		clientID = e.cfg.Clients[0].ID
	}
	target := ""
	if len(args) == 2 {
		target = args[1]
		if !config.ValidMatrixUserID(target) {
			return fmt.Errorf("%q is not a Matrix user ID (@localpart:server)", target)
		}
	} else {
		target = e.matrixUserID(p)
	}
	if target == "" {
		fmt.Println("associate: set matrix.server_name (or pass the existing Matrix user ID) to get the line")
		return nil
	}
	fmt.Printf("associate: !admin query oauth associate %s %s --claim sub=%s\n", clientID, target, p.Sub)
	return nil
}

// held lists held hosts and approves one (spec 6). Approval takes effect
// at the next new-person login from that host, which also resets the
// creation window.
func (e *adminEnv) held(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "list" {
		hosts, err := e.st.HeldHosts(ctx)
		if err != nil {
			return err
		}
		if len(hosts) == 0 {
			fmt.Println("no held hosts")
			return nil
		}
		for _, h := range hosts {
			state := "held"
			if !h.ApprovedAt.IsZero() {
				state = "approved " + h.ApprovedAt.Format(time.RFC3339) + " (takes effect at next new login)"
			}
			fmt.Printf("%s\t%s\tsince %s\t%s\n", h.Host, state, h.HeldAt.Format(time.RFC3339), h.Reason)
		}
		return nil
	}
	if args[0] == "approve" && len(args) == 2 {
		host := strings.ToLower(strings.TrimSpace(args[1]))
		if err := e.st.ApproveHost(ctx, host); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return fmt.Errorf("host %s is not held", host)
			}
			return err
		}
		_ = e.st.Audit(ctx, "host_approved", "", "", host+" (admin CLI)")
		fmt.Printf("approved %s; new people from there may join from the next login\n", host)
		return nil
	}
	return errors.New("usage: fedimtx-bridge held [-config path] list | approve <host>")
}

// setMatrixUser records which Matrix account on_dead acts on, for an
// existing account linked with associate instead of created by a bridge
// login (spec 9, 11). "-" clears it back to the localpart form.
func (e *adminEnv) setMatrixUser(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return errors.New("usage: fedimtx-bridge set-matrix-user [-config path] @user@host @mxid:server (or - to clear)")
	}
	a, p, err := e.personFor(ctx, args[0])
	if err != nil {
		return err
	}
	userID := args[1]
	if userID == "-" {
		userID = ""
	} else if !config.ValidMatrixUserID(userID) {
		return fmt.Errorf("%q is not a Matrix user ID (@localpart:server)", userID)
	}
	if err := e.st.SetMatrixUserID(ctx, p.Sub, userID); err != nil {
		return err
	}
	_ = e.st.Audit(ctx, "matrix_user_set", p.Sub, a.Acct, userID)
	if userID == "" {
		fmt.Printf("@%s: Matrix user cleared; on_dead uses the localpart form again\n", a.Acct)
	} else {
		fmt.Printf("@%s: on_dead now acts on %s\n", a.Acct, userID)
	}
	return nil
}

// unlock takes off a lock the bridge set, by hand. If the person is
// still dead and on_dead says lock, the next reconcile locks again;
// change the setting or revive the upstream first in that case.
func (e *adminEnv) unlock(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: fedimtx-bridge unlock [-config path] @user@host")
	}
	a, p, err := e.personFor(ctx, args[0])
	if err != nil {
		return err
	}
	userID := e.matrixUserID(p)
	if userID == "" {
		return errors.New("no Matrix user ID known: set matrix.server_name or use set-matrix-user")
	}
	mc, err := buildMatrix(e.cfg)
	if err != nil {
		return err
	}
	if mc == nil {
		return errors.New("matrix.base_url and matrix.admin_token_file are not configured")
	}
	if err := mc.SetLocked(ctx, userID, false); err != nil {
		return err
	}
	if err := e.st.SetMatrixLocked(ctx, p.Sub, false); err != nil {
		return err
	}
	_ = e.st.Audit(ctx, "matrix_unlocked", p.Sub, a.Acct, userID+" (admin CLI)")
	fmt.Printf("unlocked %s (@%s)\n", userID, a.Acct)
	if p.State == "dead" && e.cfg.OnDead.Any() {
		fmt.Println("note: the person is still dead; if on_dead says lock for their reason, the bridge will lock again")
	}
	return nil
}

// revokeSessions bumps the person's session generation, invalidating
// every bridge session issued so far (spec 5). It is the response to a
// possibly stolen session cookie: account management stops at once,
// and the person gets a fresh session at their next downstream login.
// Downstream (Matrix) sessions are not touched; on_dead's lock/logout
// are the tools for those.
func (e *adminEnv) revokeSessions(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: fedimtx-bridge revoke-sessions [-config path] @user@host")
	}
	a, p, err := e.personFor(ctx, args[0])
	if err != nil {
		return err
	}
	gen, err := e.st.BumpSessionGen(ctx, p.Sub)
	if err != nil {
		return err
	}
	_ = e.st.Audit(ctx, "sessions_revoked", p.Sub, a.Acct, "admin CLI")
	fmt.Printf("@%s: bridge sessions invalidated (generation %d); the next login issues a fresh one\n", a.Acct, gen)
	return nil
}
