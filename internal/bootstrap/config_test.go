package bootstrap

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shybily/keynest/internal/i18n"
)

func lookup(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func existingDatabase(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "keynest.db")
	if err := os.WriteFile(path, []byte("sqlite"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func baseEnv(path string) map[string]string {
	return map[string]string{
		"KEYNEST_DB":             path,
		"KEYNEST_ADMIN_PASSWORD": "admin-password-long-enough",
		"KEYNEST_AUTH_SECRET":    strings.Repeat("a", 32),
		"KEYNEST_ENCRYPTION_KEY": strings.Repeat("b", 32),
	}
}

func TestParameterTableIsStable(t *testing.T) {
	wantEnv := []string{
		"KEYNEST_ADDR", "KEYNEST_DB", "KEYNEST_ADMIN_PASSWORD", "KEYNEST_AUTH_SECRET",
		"KEYNEST_ENCRYPTION_KEY", "KEYNEST_TRUSTED_PROXIES", "KEYNEST_PUBLIC_URL",
		"KEYNEST_CLOUDFLARE_ENABLED", "KEYNEST_CLOUDFLARE_API_TOKEN", "KEYNEST_CLOUDFLARE_ZONE_ID",
	}
	if len(params) != len(wantEnv)+1 {
		t.Fatalf("parameter count = %d, want %d (existing env vars plus the rotation switch)", len(params), len(wantEnv)+1)
	}
	seenEnv := map[string]bool{}
	seenName := map[string]bool{}
	for _, p := range params {
		if seenName[p.Long] {
			t.Fatalf("duplicate flag %q", p.Long)
		}
		seenName[p.Long] = true
		if p.Short != "" {
			if len(p.Short) != 1 {
				t.Fatalf("short name %q for %q must be one character", p.Short, p.Long)
			}
			if seenName[p.Short] {
				t.Fatalf("duplicate short flag %q", p.Short)
			}
			seenName[p.Short] = true
		}
		if p.Env == "" {
			continue
		}
		seenEnv[p.Env] = true
	}
	for _, env := range wantEnv {
		if !seenEnv[env] {
			t.Fatalf("environment variable %q is not mapped to a flag", env)
		}
	}
}

func TestParseRequiresDatabasePath(t *testing.T) {
	if _, err := Parse(nil, lookup(nil)); err == nil {
		t.Fatal("expected an error when no database path is given")
	} else if !strings.Contains(err.Error(), "database path is required") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseGeneratesSecretsForNewDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.db")
	cfg, err := Parse([]string{"-d", path}, lookup(nil))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Generated) != 3 {
		t.Fatalf("generated %d secrets, want 3", len(cfg.Generated))
	}
	if len(cfg.AdminPassword) != passwordLength {
		t.Fatalf("password length = %d, want %d", len(cfg.AdminPassword), passwordLength)
	}
	for _, ambiguous := range []string{"0", "O", "1", "l", "I"} {
		if strings.Contains(cfg.AdminPassword, ambiguous) {
			t.Fatalf("generated password contains ambiguous character %q", ambiguous)
		}
	}
	for _, secret := range []string{cfg.AuthSecret, cfg.EncryptionKey} {
		if len(secret) < 32 {
			t.Fatalf("generated secret is too short: %d bytes", len(secret))
		}
	}
	if cfg.AuthSecret == cfg.EncryptionKey {
		t.Fatal("auth secret and encryption key must differ")
	}
	if cfg.SourceLabel("auth-secret") != "generated" {
		t.Fatalf("unexpected source label %q", cfg.SourceLabel("auth-secret"))
	}
}

func TestParseRejectsExistingDatabaseWithoutSecrets(t *testing.T) {
	path := existingDatabase(t)
	_, err := Parse([]string{"-d", path}, lookup(nil))
	if err == nil {
		t.Fatal("expected an error for an existing database without secrets")
	}
	for _, env := range []string{"KEYNEST_ADMIN_PASSWORD", "KEYNEST_AUTH_SECRET", "KEYNEST_ENCRYPTION_KEY"} {
		if !strings.Contains(err.Error(), env) {
			t.Fatalf("error does not mention %s: %v", env, err)
		}
	}
}

func TestParseFlagOverridesEnvironment(t *testing.T) {
	path := existingDatabase(t)
	env := baseEnv(path)
	env["KEYNEST_ADDR"] = ":1111"
	env["KEYNEST_ADMIN_PASSWORD"] = "password-from-environment"

	cfg, err := Parse([]string{"-d", path, "-a", ":2222", "-p", "password-from-flag"}, lookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != ":2222" {
		t.Fatalf("addr = %q, want the flag value", cfg.Addr)
	}
	if cfg.AdminPassword != "password-from-flag" {
		t.Fatalf("admin password = %q, want the flag value", cfg.AdminPassword)
	}
	if cfg.SourceLabel("addr") != "-a/--addr" {
		t.Fatalf("unexpected source label %q", cfg.SourceLabel("addr"))
	}
}

func TestParseShortFlags(t *testing.T) {
	path := existingDatabase(t)
	env := baseEnv(path)
	cfg, err := Parse([]string{
		"-d", path,
		"-a", ":9000",
		"-p", "short-flag-password",
		"-s", strings.Repeat("s", 32),
		"-k", strings.Repeat("k", 32),
		"-t", "10.0.0.1, 10.0.0.0/8",
		"-u", "https://config.example.com",
	}, lookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != ":9000" || cfg.AdminPassword != "short-flag-password" {
		t.Fatalf("short flags were not applied: %+v", cfg)
	}
	if len(cfg.TrustedProxies) != 2 || cfg.TrustedProxies[0] != "10.0.0.1" || cfg.TrustedProxies[1] != "10.0.0.0/8" {
		t.Fatalf("trusted proxies = %v", cfg.TrustedProxies)
	}
	if cfg.PublicURL != "https://config.example.com" {
		t.Fatalf("public url = %q", cfg.PublicURL)
	}
}

func TestParseRejectsShortSecret(t *testing.T) {
	path := existingDatabase(t)
	env := baseEnv(path)
	env["KEYNEST_ENCRYPTION_KEY"] = "too-short"
	_, err := Parse([]string{"-d", path}, lookup(env))
	if err == nil {
		t.Fatal("expected an error for a short encryption key")
	}
	if !strings.Contains(err.Error(), "KEYNEST_ENCRYPTION_KEY") || !strings.Contains(err.Error(), "got 9") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestParseCloudflareTriState(t *testing.T) {
	path := existingDatabase(t)
	env := baseEnv(path)
	env["KEYNEST_CLOUDFLARE_ENABLED"] = "true"

	cfg, err := Parse([]string{"-d", path}, lookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.CloudflareEnabled {
		t.Fatal("environment value should enable Cloudflare")
	}

	cfg, err = Parse([]string{"-d", path, "-cloudflare-enabled=false"}, lookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CloudflareEnabled {
		t.Fatal("flag should override the environment value")
	}

	env["KEYNEST_CLOUDFLARE_ENABLED"] = "not-a-bool"
	cfg, err = Parse([]string{"-d", path}, lookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.CloudflareEnabled || cfg.CloudflareValidationError == "" {
		t.Fatalf("invalid environment value should be reported: %+v", cfg)
	}
}

func TestParseWarnsAboutWeakPassword(t *testing.T) {
	path := existingDatabase(t)
	env := baseEnv(path)
	env["KEYNEST_ADMIN_PASSWORD"] = "short"
	cfg, err := Parse([]string{"-d", path}, lookup(env))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.WeakPassword {
		t.Fatal("expected a weak password warning")
	}
}

func TestParseHelpAndUnknownFlag(t *testing.T) {
	if _, err := Parse([]string{"-h"}, lookup(nil)); !errors.Is(err, ErrHelp) {
		t.Fatalf("expected ErrHelp, got %v", err)
	}
	if _, err := Parse([]string{"-nope"}, lookup(nil)); err == nil {
		t.Fatal("expected an error for an unknown flag")
	}
}

func TestHelpListsEveryParameter(t *testing.T) {
	for _, lang := range []i18n.Lang{i18n.EN, i18n.ZHCN} {
		text := Help(lang, "0.0.0")
		for _, p := range params {
			if !strings.Contains(text, "--"+p.Long) {
				t.Fatalf("%s help is missing --%s", lang, p.Long)
			}
			if p.Short != "" && !strings.Contains(text, "-"+p.Short+",") {
				t.Fatalf("%s help is missing -%s", lang, p.Short)
			}
			if p.Env != "" && !strings.Contains(text, p.Env) {
				t.Fatalf("%s help is missing %s", lang, p.Env)
			}
		}
	}
}
