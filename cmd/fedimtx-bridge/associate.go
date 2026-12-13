package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/config"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/identity"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/matrixadmin"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/netguard"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/resolve"
)

// Pre-assignment and withdrawal of the downstream association
// (spec 11), for the cases the self-service link does not cover.
// Neither command touches the bridge database: associate computes
// the sub from the upstream account's internal ID, which is the sub
// that account's first login will present, so the approval can be
// registered before the person exists here. Both print the
// admin-room line by default; -send posts it to the configured
// admin room instead.

// associateCmd prints (or sends) the associate line for an upstream
// account that has not logged in yet.
func associateCmd(args []string) error {
	fs := flag.NewFlagSet("associate", flag.ExitOnError)
	configPath := fs.String("config", "/etc/fedimtx-bridge/config.toml", "configuration file")
	clientID := fs.String("client", "", "downstream client id (default: the only configured client)")
	send := fs.Bool("send", false, "send the line to the configured admin room instead of printing it")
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
	if len(positional) != 2 {
		return errors.New("usage: fedimtx-bridge associate [-config path] [-client id] [-send] @user@host @existing:server")
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	acct, err := parseAcct(positional[0])
	if err != nil {
		return err
	}
	user, host, _ := strings.Cut(acct, "@")
	target := positional[1]
	if !config.ValidMatrixUserID(target) {
		return fmt.Errorf("%q is not a Matrix user ID (@localpart:server)", target)
	}
	if *clientID == "" {
		if len(cfg.Clients) != 1 {
			return errors.New("several clients configured; pass -client <id>")
		}
		*clientID = cfg.Clients[0].ID
	}
	subKey, err := config.ReadSymmetricKey(cfg.Keys.SubKeyFile)
	if err != nil {
		return err
	}
	hc := netguard.Client(netguard.Options{PrivateHosts: cfg.Servers.AllowPrivateHosts}, nil)
	canonical, id, err := resolve.LookupAccountID(context.Background(), hc, user, host)
	if err != nil {
		return err
	}
	sub := identity.Sub(subKey, canonical, id)
	line := matrixadmin.AssociateLine(*clientID, target, sub)
	fmt.Printf("acct: @%s@%s\n", user, canonical)
	if !*send {
		fmt.Printf("associate: %s\n", line)
		fmt.Println("note: the approval lasts 24 hours and is consumed by the first login; run it again if it lapses")
		return nil
	}
	mc, err := buildMatrix(cfg)
	if err != nil {
		return err
	}
	if mc == nil || mc.AdminRoomID == "" {
		return errors.New("-send needs matrix.base_url, matrix.admin_token_file and matrix.admin_room_id")
	}
	if err := mc.SendAdminCommand(context.Background(), line); err != nil {
		return err
	}
	fmt.Printf("sent to the admin room: %s\n", line)
	fmt.Println("note: the approval lasts 24 hours and is consumed by the first login; check the admin room for Tuwunel's reply")
	return nil
}

// unassociateCmd prints (or sends) the line that deletes every OAuth
// association of a Matrix account. There is no per-provider form:
// this also drops associations made through other providers, and a
// committed association's next login creates a new Matrix account
// unless the person is re-associated first.
func unassociateCmd(args []string) error {
	fs := flag.NewFlagSet("unassociate", flag.ExitOnError)
	configPath := fs.String("config", "/etc/fedimtx-bridge/config.toml", "configuration file")
	send := fs.Bool("send", false, "send the line to the configured admin room instead of printing it")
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
	if len(positional) != 1 {
		return errors.New("usage: fedimtx-bridge unassociate [-config path] [-send] @user:server")
	}
	target := positional[0]
	if !config.ValidMatrixUserID(target) {
		return fmt.Errorf("%q is not a Matrix user ID (@localpart:server)", target)
	}
	line := matrixadmin.UnassociateLine(target)
	if !*send {
		fmt.Printf("unassociate: %s\n", line)
		fmt.Println("note: this deletes every OAuth association of the account, including other providers'")
		return nil
	}
	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	mc, err := buildMatrix(cfg)
	if err != nil {
		return err
	}
	if mc == nil || mc.AdminRoomID == "" {
		return errors.New("-send needs matrix.base_url, matrix.admin_token_file and matrix.admin_room_id")
	}
	if err := mc.SendAdminCommand(context.Background(), line); err != nil {
		return err
	}
	fmt.Printf("sent to the admin room: %s\n", line)
	fmt.Println("note: this deletes every OAuth association of the account, including other providers'; check the admin room for Tuwunel's reply")
	return nil
}
