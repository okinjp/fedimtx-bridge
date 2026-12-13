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

// Pre-assignment of the downstream association and deletion of
// its OAuth sessions (spec 11), for the cases the self-service
// link does not cover. Neither command touches the bridge
// database: associate computes the sub from the upstream
// account's internal ID, which is the sub that account's first
// login will present, so the approval can be registered before
// the person exists here. Both print the admin-room line by
// default; -send posts it to the configured admin room, waits
// for the admin bot's reply and shows it, so a refusal is
// visible instead of silent.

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
	reply, err := mc.AssociateReply(context.Background(), *clientID, target, sub)
	if reply != "" {
		fmt.Printf("reply: %s\n", reply)
	}
	if err != nil {
		return err
	}
	fmt.Println("note: the approval lasts 24 hours and is consumed by the first login; run it again if it lapses")
	return nil
}

// oauthDeleteCmd prints (or sends) the line that deletes the OAuth
// sessions of a Matrix account. It does not unlink the account:
// measured in the lab (2026-12-13), the next login with the same
// upstream account lands on the same Matrix account, so there is
// currently no way to remove the link itself. There is no
// per-provider form either; sessions made through other providers
// are deleted too. The old name unassociate remains as an alias.
func oauthDeleteCmd(args []string) error {
	fs := flag.NewFlagSet("oauth-delete", flag.ExitOnError)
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
		return errors.New("usage: fedimtx-bridge oauth-delete [-config path] [-send] @user:server")
	}
	target := positional[0]
	if !config.ValidMatrixUserID(target) {
		return fmt.Errorf("%q is not a Matrix user ID (@localpart:server)", target)
	}
	line := matrixadmin.OAuthDeleteLine(target)
	note := "note: this deletes the account's OAuth sessions (including other providers'); it does not unlink the account — the next login lands on the same account"
	if !*send {
		fmt.Printf("oauth-delete: %s\n", line)
		fmt.Println(note)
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
	reply, err := mc.OAuthDeleteReply(context.Background(), target)
	if reply != "" {
		fmt.Printf("reply: %s\n", reply)
	}
	if err != nil {
		return err
	}
	fmt.Println(note)
	return nil
}
