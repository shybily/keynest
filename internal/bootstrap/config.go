package bootstrap

import (
	"errors"
	"flag"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/shybily/keynest/internal/i18n"
)

// Source records where a configuration value came from.
type Source string

const (
	SourceDefault   Source = "default"
	SourceFlag      Source = "flag"
	SourceEnv       Source = "env"
	SourceGenerated Source = "generated"
)

// Generated is a secret created for the current run.
type Generated struct {
	Env   string
	Value string
}

// ErrHelp signals that the usage text should be printed.
var ErrHelp = errors.New("help requested")

// Error is a localized startup error.
type Error struct {
	Lang    i18n.Lang
	Message i18n.Message
	Args    []any
}

func (e *Error) Error() string { return e.Lang.T(e.Message, e.Args...) }

// Config is the resolved startup configuration.
type Config struct {
	Lang                      i18n.Lang
	Addr                      string
	DBPath                    string
	AdminPassword             string
	AuthSecret                string
	EncryptionKey             string
	TrustedProxies            []string
	CloudflareEnabled         bool
	CloudflareValidationError string
	CloudflareAPIToken        string
	CloudflareZoneID          string
	PublicURL                 string
	RotateAuthSecret          bool
	Generated                 []Generated
	WeakPassword              bool

	sources map[string]Source
}

// Parse resolves flags, environment variables and generated defaults.
//
// Precedence is: command line flag > environment variable > default. Empty
// values are treated as unset. Secrets are only generated when the database
// does not exist yet; an existing database must be given explicit secrets so a
// regenerated encryption key can never make stored configuration unreadable.
func Parse(args []string, getenv func(string) string) (Config, error) {
	cfg := Config{Lang: i18n.DetectFrom(getenv), sources: map[string]Source{}}

	fs := flag.NewFlagSet("keynest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}

	stringFlags := map[string]*string{}
	triStates := map[string]*triBool{}
	switches := map[string]*bool{}
	for _, p := range params {
		switch p.Kind {
		case kindString:
			value := new(string)
			stringFlags[p.Long] = value
			fs.StringVar(value, p.Long, "", "")
			if p.Short != "" {
				fs.StringVar(value, p.Short, "", "")
			}
		case kindTriBool:
			value := &triBool{}
			triStates[p.Long] = value
			fs.Var(value, p.Long, "")
			if p.Short != "" {
				fs.Var(value, p.Short, "")
			}
		case kindBool:
			value := new(bool)
			switches[p.Long] = value
			fs.BoolVar(value, p.Long, false, "")
			if p.Short != "" {
				fs.BoolVar(value, p.Short, false, "")
			}
		}
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return cfg, ErrHelp
		}
		return cfg, &Error{Lang: cfg.Lang, Message: i18n.ErrFlagParse, Args: []any{err.Error()}}
	}
	hit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { hit[f.Name] = true })

	for _, p := range params {
		explicit := hit[p.Long] || (p.Short != "" && hit[p.Short])
		switch p.Kind {
		case kindString:
			value, source := "", SourceDefault
			if explicit {
				if v := *stringFlags[p.Long]; v != "" {
					value, source = v, SourceFlag
				}
			}
			if value == "" && p.Env != "" {
				if raw := getenv(p.Env); strings.TrimSpace(raw) != "" {
					value, source = raw, SourceEnv
				}
			}
			if value == "" && p.Default != "" {
				value, source = p.Default, SourceDefault
			}
			cfg.sources[p.Long] = source
			cfg.setString(p.Long, value)
		case kindTriBool:
			if explicit {
				cfg.CloudflareEnabled = triStates[p.Long].value
				cfg.sources[p.Long] = SourceFlag
				continue
			}
			raw := strings.TrimSpace(getenv(p.Env))
			if raw == "" {
				cfg.sources[p.Long] = SourceDefault
				continue
			}
			parsed, err := strconv.ParseBool(raw)
			if err != nil {
				cfg.CloudflareEnabled = true
				cfg.CloudflareValidationError = cfg.Lang.T(i18n.ErrCloudflareEnabledValue, p.Env)
			} else {
				cfg.CloudflareEnabled = parsed
			}
			cfg.sources[p.Long] = SourceEnv
		case kindBool:
			if explicit {
				cfg.setBool(p.Long, *switches[p.Long])
				cfg.sources[p.Long] = SourceFlag
			} else {
				cfg.sources[p.Long] = SourceDefault
			}
		}
	}

	if strings.TrimSpace(cfg.DBPath) == "" {
		return cfg, &Error{Lang: cfg.Lang, Message: i18n.ErrDBRequired}
	}
	existing := databaseExists(cfg.DBPath)

	secrets := []string{"admin-password", "auth-secret", "encryption-key"}
	if existing {
		missing := make([]string, 0, len(secrets))
		for _, long := range secrets {
			if cfg.secretValue(long) == "" {
				p, _ := paramByLong(long)
				missing = append(missing, p.Env)
			}
		}
		if len(missing) > 0 {
			return cfg, &Error{Lang: cfg.Lang, Message: i18n.ErrSecretsMissingExisting,
				Args: []any{cfg.DBPath, strings.Join(missing, ", ")}}
		}
	} else {
		for _, long := range secrets {
			if cfg.secretValue(long) != "" {
				continue
			}
			p, _ := paramByLong(long)
			var (
				value string
				err   error
			)
			if long == "admin-password" {
				value, err = generatePassword()
			} else {
				value, err = generateSecret()
			}
			if err != nil {
				return cfg, &Error{Lang: cfg.Lang, Message: i18n.ErrSecretGenerate, Args: []any{err}}
			}
			cfg.setString(long, value)
			cfg.sources[long] = SourceGenerated
			cfg.Generated = append(cfg.Generated, Generated{Env: p.Env, Value: value})
		}
	}

	for _, long := range []string{"auth-secret", "encryption-key"} {
		value := cfg.secretValue(long)
		if len(value) >= 32 {
			continue
		}
		p, _ := paramByLong(long)
		return cfg, &Error{Lang: cfg.Lang, Message: i18n.ErrSecretTooShort,
			Args: []any{p.Env, cfg.SourceLabel(long), 32, len(value)}}
	}
	if cfg.AdminPassword != "" && len(cfg.AdminPassword) < 12 {
		cfg.WeakPassword = true
	}
	return cfg, nil
}

// SourceLabel describes where a value came from, for error messages.
func (c Config) SourceLabel(long string) string {
	p, ok := paramByLong(long)
	if !ok {
		return long
	}
	switch c.sources[long] {
	case SourceFlag:
		if p.Short != "" {
			return "-" + p.Short + "/--" + p.Long
		}
		return "--" + p.Long
	case SourceEnv:
		return p.Env
	case SourceGenerated:
		return "generated"
	default:
		return "default"
	}
}

func (c *Config) setString(long, value string) {
	switch long {
	case "addr":
		c.Addr = value
	case "db":
		c.DBPath = value
	case "admin-password":
		c.AdminPassword = value
	case "auth-secret":
		c.AuthSecret = value
	case "encryption-key":
		c.EncryptionKey = value
	case "trusted-proxies":
		c.TrustedProxies = splitList(value)
	case "public-url":
		c.PublicURL = value
	case "cloudflare-api-token":
		c.CloudflareAPIToken = value
	case "cloudflare-zone-id":
		c.CloudflareZoneID = value
	}
}

func (c *Config) setBool(long string, value bool) {
	if long == "rotate-auth-secret" {
		c.RotateAuthSecret = value
	}
}

func (c Config) secretValue(long string) string {
	switch long {
	case "admin-password":
		return c.AdminPassword
	case "auth-secret":
		return c.AuthSecret
	case "encryption-key":
		return c.EncryptionKey
	default:
		return ""
	}
}

// databaseExists reports whether the path already holds a database file. An
// empty file is treated as a fresh database.
func databaseExists(path string) bool {
	if path == "" || path == ":memory:" {
		return false
	}
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return false
	}
	return info.Size() > 0
}

func splitList(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// triBool distinguishes "not set" from an explicit false value.
type triBool struct {
	value bool
	set   bool
}

func (t *triBool) String() string { return strconv.FormatBool(t.value) }

func (t *triBool) Set(raw string) error {
	value, err := strconv.ParseBool(raw)
	if err != nil {
		return err
	}
	t.value = value
	t.set = true
	return nil
}

func (t *triBool) IsBoolFlag() bool { return true }
