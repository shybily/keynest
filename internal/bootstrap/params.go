package bootstrap

import (
	"strings"

	"github.com/shybily/keynest/internal/i18n"
)

// kind describes how a parameter is parsed.
type kind int

const (
	kindString kind = iota
	kindBool
	kindTriBool
)

// group orders parameters in the help output.
type group int

const (
	groupService group = iota
	groupSecurity
	groupNetwork
	groupCloudflare
	groupOther
)

// param is one command line parameter and its environment counterpart.
type param struct {
	Long      string
	Short     string
	Env       string
	Kind      kind
	Default   string
	Required  bool
	Generated bool
	Group     group
	Help      i18n.Message
}

// params is the single source of truth for flag registration, help output and
// the parameter snapshot test. Only parameters backed by an existing
// environment variable are listed, plus the auth secret rotation switch which
// is required to make a rejected rotation recoverable.
var params = []param{
	{Long: "addr", Short: "a", Env: "KEYNEST_ADDR", Kind: kindString, Default: ":8080", Group: groupService, Help: i18n.HelpAddr},
	{Long: "db", Short: "d", Env: "KEYNEST_DB", Kind: kindString, Required: true, Group: groupService, Help: i18n.HelpDB},
	{Long: "admin-password", Short: "p", Env: "KEYNEST_ADMIN_PASSWORD", Kind: kindString, Generated: true, Group: groupSecurity, Help: i18n.HelpAdminPassword},
	{Long: "auth-secret", Short: "s", Env: "KEYNEST_AUTH_SECRET", Kind: kindString, Generated: true, Group: groupSecurity, Help: i18n.HelpAuthSecret},
	{Long: "encryption-key", Short: "k", Env: "KEYNEST_ENCRYPTION_KEY", Kind: kindString, Generated: true, Group: groupSecurity, Help: i18n.HelpEncryptionKey},
	{Long: "trusted-proxies", Short: "t", Env: "KEYNEST_TRUSTED_PROXIES", Kind: kindString, Group: groupNetwork, Help: i18n.HelpTrustedProxies},
	{Long: "public-url", Short: "u", Env: "KEYNEST_PUBLIC_URL", Kind: kindString, Group: groupNetwork, Help: i18n.HelpPublicURL},
	{Long: "cloudflare-enabled", Env: "KEYNEST_CLOUDFLARE_ENABLED", Kind: kindTriBool, Default: "false", Group: groupCloudflare, Help: i18n.HelpCloudflareEnabled},
	{Long: "cloudflare-api-token", Env: "KEYNEST_CLOUDFLARE_API_TOKEN", Kind: kindString, Group: groupCloudflare, Help: i18n.HelpCloudflareToken},
	{Long: "cloudflare-zone-id", Env: "KEYNEST_CLOUDFLARE_ZONE_ID", Kind: kindString, Group: groupCloudflare, Help: i18n.HelpCloudflareZone},
	{Long: "rotate-auth-secret", Kind: kindBool, Default: "false", Group: groupOther, Help: i18n.HelpRotateAuthSecret},
}

func paramByLong(long string) (param, bool) {
	for _, p := range params {
		if p.Long == long {
			return p, true
		}
	}
	return param{}, false
}

func groupTitle(g group) i18n.Message {
	switch g {
	case groupService:
		return i18n.HelpGroupService
	case groupSecurity:
		return i18n.HelpGroupSecurity
	case groupNetwork:
		return i18n.HelpGroupNetwork
	case groupCloudflare:
		return i18n.HelpGroupCloudflare
	default:
		return i18n.HelpGroupOther
	}
}

// Help renders the localized usage text.
func Help(lang i18n.Lang, version string) string {
	type entry struct{ left, right string }
	entries := map[group][]entry{}
	width := 0
	for _, p := range params {
		left := "  "
		if p.Short != "" {
			left += "-" + p.Short + ", "
		} else {
			left += "    "
		}
		left += "--" + p.Long
		if p.Kind == kindString {
			left += " string"
		}
		entries[p.Group] = append(entries[p.Group], entry{left: left, right: helpLine(lang, p)})
		if len(left) > width {
			width = len(left)
		}
	}

	var b strings.Builder
	b.WriteString(lang.T(i18n.HelpTitle, version))
	b.WriteString("\n\n")
	b.WriteString(lang.T(i18n.HelpUsage))
	b.WriteString("\n")
	for _, g := range []group{groupService, groupSecurity, groupNetwork, groupCloudflare, groupOther} {
		list := entries[g]
		if len(list) == 0 {
			continue
		}
		b.WriteString("\n")
		b.WriteString(lang.T(groupTitle(g)))
		b.WriteString("\n")
		for _, item := range list {
			b.WriteString(item.left)
			b.WriteString(strings.Repeat(" ", width-len(item.left)+2))
			b.WriteString(item.right)
			b.WriteString("\n")
		}
	}
	b.WriteString("\n")
	b.WriteString(lang.T(i18n.HelpPriority))
	b.WriteString("\n\n")
	b.WriteString(lang.T(i18n.HelpExamples))
	b.WriteString("\n")
	return b.String()
}

func helpLine(lang i18n.Lang, p param) string {
	meta := make([]string, 0, 3)
	if p.Env != "" {
		meta = append(meta, lang.T(i18n.HelpMetaEnv, p.Env))
	} else {
		meta = append(meta, lang.T(i18n.HelpMetaNoEnv))
	}
	switch {
	case p.Required:
		meta = append(meta, lang.T(i18n.HelpMetaRequired))
	case p.Generated:
		meta = append(meta, lang.T(i18n.HelpMetaGenerated))
	case p.Default != "":
		value := p.Default
		if p.Kind == kindString {
			value = "\"" + value + "\""
		}
		meta = append(meta, lang.T(i18n.HelpMetaDefault, value))
	}
	return lang.T(p.Help) + " (" + strings.Join(meta, "; ") + ")"
}
