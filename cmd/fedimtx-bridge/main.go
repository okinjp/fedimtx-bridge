// Command fedimtx-bridge runs the Fediverse-to-OIDC bridge.
//
//	fedimtx-bridge serve -config /etc/fedimtx-bridge/config.toml
//	fedimtx-bridge keygen -out signing-2027-01.pem     # RS256 signing key
//	fedimtx-bridge secretgen -out sub.key              # 32-byte symmetric key
//	fedimtx-bridge check -config config.toml           # load and validate only
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/config"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/keys"
	"gitlab.com/okin-jp-group/fedimtx-bridge/internal/oidc"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:], false)
	case "check":
		err = serve(os.Args[2:], true)
	case "keygen":
		err = writeNew(os.Args[2:], "keygen", keys.Generate)
	case "secretgen":
		err = writeNew(os.Args[2:], "secretgen", func() ([]byte, error) {
			b := make([]byte, 32)
			if _, err := rand.Read(b); err != nil {
				return nil, err
			}
			return []byte(base64.StdEncoding.EncodeToString(b) + "\n"), nil
		})
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fedimtx-bridge:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: fedimtx-bridge serve|check|keygen|secretgen [flags]")
	os.Exit(2)
}

// writeNew writes a fresh secret to -out, refusing to overwrite.
func writeNew(args []string, name string, gen func() ([]byte, error)) error {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	out := fs.String("out", "", "file to create (mode 0600)")
	fs.Parse(args)
	if *out == "" {
		return errors.New(name + ": -out is required")
	}
	b, err := gen()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func serve(args []string, checkOnly bool) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	path := fs.String("config", "/etc/fedimtx-bridge/config.toml", "configuration file")
	fs.Parse(args)

	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	srcs := make([]keys.Source, len(cfg.Keys.Signing))
	for i, k := range cfg.Keys.Signing {
		srcs[i] = keys.Source{File: k.File, Created: k.Created}
	}
	ks, err := keys.Load(srcs)
	if err != nil {
		return err
	}
	for _, f := range []string{cfg.Keys.CookieKeyFile, cfg.Keys.CodeKeyFile, cfg.Keys.SubKeyFile} {
		if _, err := config.ReadSymmetricKey(f); err != nil {
			return err
		}
	}
	if cfg.Server.Mode != config.ModeStateless {
		if _, err := config.ReadSymmetricKey(cfg.Keys.UpstreamKeyFile); err != nil {
			return err
		}
	}
	now := time.Now()
	if _, err := ks.Active(now); err != nil {
		return err
	}
	if ks.Due(now) {
		slog.Warn("signing key is older than 90 days; add a new key", "keygen", "fedimtx-bridge keygen")
	}
	if checkOnly {
		fmt.Println("config ok")
		return nil
	}
	if cfg.Server.Mode != config.ModeStateless {
		return fmt.Errorf("mode %q is not implemented yet", cfg.Server.Mode)
	}

	mux := http.NewServeMux()
	(&oidc.Handler{Discovery: oidc.NewDiscovery(cfg.Server.Issuer), Keys: ks, Now: time.Now}).Register(mux)
	srv := &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	slog.Info("listening", "addr", cfg.Server.Listen, "issuer", cfg.Server.Issuer, "mode", cfg.Server.Mode)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
