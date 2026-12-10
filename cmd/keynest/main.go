package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/shybily/keynest/internal/bootstrap"
	"github.com/shybily/keynest/internal/i18n"
	"github.com/shybily/keynest/internal/server"
	"github.com/shybily/keynest/internal/store"
)

var version = "0.5.0"

func main() {
	cfg, err := bootstrap.Parse(os.Args[1:], os.Getenv)
	if err != nil {
		if errors.Is(err, bootstrap.ErrHelp) {
			fmt.Print(bootstrap.Help(cfg.Lang, version))
			return
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	lang := cfg.Lang

	if len(cfg.Generated) > 0 {
		fmt.Fprint(os.Stderr, bootstrap.Banner(cfg))
	}
	if cfg.WeakPassword {
		slog.Warn(lang.T(i18n.WarnWeakPassword), "event", "weak_admin_password")
	}

	repository, err := store.OpenWithOptions(store.OpenOptions{
		Path:             cfg.DBPath,
		EncryptionSecret: cfg.EncryptionKey,
		AuthSecret:       cfg.AuthSecret,
		RotateAuthSecret: cfg.RotateAuthSecret,
	})
	if err != nil {
		switch {
		case errors.Is(err, store.ErrEncryptionKeyMismatch):
			fmt.Fprintln(os.Stderr, lang.T(i18n.ErrEncryptionKeyMismatch, cfg.DBPath))
		case errors.Is(err, store.ErrAuthSecretMismatch):
			fmt.Fprintln(os.Stderr, lang.T(i18n.ErrAuthSecretMismatch, cfg.SourceLabel("auth-secret")))
		default:
			fmt.Fprintln(os.Stderr, lang.T(i18n.ErrDBOpen, err))
		}
		os.Exit(1)
	}
	defer repository.Close()

	if repository.KeyCheckInitialized() {
		slog.Info(lang.T(i18n.InfoKeyCheckInitialized), "event", "key_check_initialized", "database", cfg.DBPath)
	}
	if repository.AuthSecretRotated() {
		slog.Warn(lang.T(i18n.WarnAuthSecretRotated), "event", "auth_secret_rotated")
	}

	cloudflare := server.CloudflareConfig{
		Enabled:         cfg.CloudflareEnabled,
		APIToken:        cfg.CloudflareAPIToken,
		ZoneID:          cfg.CloudflareZoneID,
		PublicURL:       cfg.PublicURL,
		ValidationError: cfg.CloudflareValidationError,
	}
	slog.Info("Keynest starting", "event", "startup", "version", version,
		"address", cfg.Addr, "database", cfg.DBPath)
	app, err := server.NewWithCloudflare(repository, cfg.AdminPassword, cfg.AuthSecret, slog.Default(), cfg.TrustedProxies, cloudflare)
	if err != nil {
		fmt.Fprintln(os.Stderr, lang.T(i18n.ErrServerInit, err))
		os.Exit(1)
	}
	if err := app.Listen(cfg.Addr); err != nil {
		fmt.Fprintln(os.Stderr, lang.T(i18n.ErrListen, cfg.Addr, err))
		os.Exit(1)
	}
}
