package i18n

// Message identifies a translatable string. Identifiers are stable keys, never
// user visible text, so they can be used for tests and lookups.
type Message string

// Command line messages. English is the base language.
const (
	ErrFlagParse              Message = "err_flag_parse"
	ErrDBRequired             Message = "err_db_required"
	ErrSecretsMissingExisting Message = "err_secrets_missing_existing_db"
	ErrSecretTooShort         Message = "err_secret_too_short"
	ErrSecretGenerate         Message = "err_secret_generate"
	ErrEncryptionKeyMismatch  Message = "err_encryption_key_mismatch"
	ErrAuthSecretMismatch     Message = "err_auth_secret_mismatch"
	ErrCloudflareEnabledValue Message = "err_cloudflare_enabled_value"
	ErrDBOpen                 Message = "err_db_open"
	ErrServerInit             Message = "err_server_init"
	ErrListen                 Message = "err_listen"
	WarnWeakPassword          Message = "warn_weak_password"
	WarnAuthSecretRotated     Message = "warn_auth_secret_rotated"
	InfoKeyCheckInitialized   Message = "info_key_check_initialized"
	BannerTitle               Message = "banner_title"
	BannerFooter              Message = "banner_footer"
	HelpTitle                 Message = "help_title"
	HelpUsage                 Message = "help_usage"
	HelpGroupService          Message = "help_group_service"
	HelpGroupSecurity         Message = "help_group_security"
	HelpGroupNetwork          Message = "help_group_network"
	HelpGroupCloudflare       Message = "help_group_cloudflare"
	HelpGroupOther            Message = "help_group_other"
	HelpMetaEnv               Message = "help_meta_env"
	HelpMetaNoEnv             Message = "help_meta_no_env"
	HelpMetaDefault           Message = "help_meta_default"
	HelpMetaRequired          Message = "help_meta_required"
	HelpMetaGenerated         Message = "help_meta_generated"
	HelpPriority              Message = "help_priority"
	HelpExamples              Message = "help_examples"
	HelpAddr                  Message = "help_addr"
	HelpDB                    Message = "help_db"
	HelpAdminPassword         Message = "help_admin_password"
	HelpAuthSecret            Message = "help_auth_secret"
	HelpEncryptionKey         Message = "help_encryption_key"
	HelpTrustedProxies        Message = "help_trusted_proxies"
	HelpPublicURL             Message = "help_public_url"
	HelpCloudflareEnabled     Message = "help_cloudflare_enabled"
	HelpCloudflareToken       Message = "help_cloudflare_api_token"
	HelpCloudflareZone        Message = "help_cloudflare_zone_id"
	HelpRotateAuthSecret      Message = "help_rotate_auth_secret"
)

var catalog = map[Lang]map[Message]string{
	EN:   enMessages,
	ZHCN: zhMessages,
}

var enMessages = map[Message]string{
	ErrFlagParse: "Keynest failed to start: invalid command line\n" +
		"  %s\n" +
		"  help: keynest -h",
	ErrDBRequired: "Keynest failed to start: database path is required\n" +
		"  set it with -d/--db or the KEYNEST_DB environment variable\n" +
		"  help: keynest -h",
	ErrSecretsMissingExisting: "Keynest failed to start: secrets are required for an existing database\n" +
		"  database: %s\n" +
		"  missing: %s\n" +
		"  existing databases never auto-generate secrets; provide the values used when the database was created\n" +
		"  help: keynest -h",
	ErrSecretTooShort: "Keynest failed to start: %s is too short\n" +
		"  source: %s\n" +
		"  required: at least %d bytes, got %d\n" +
		"  help: keynest -h",
	ErrSecretGenerate: "Keynest failed to start: cannot generate secrets\n" +
		"  %v",
	ErrEncryptionKeyMismatch: "Keynest failed to start: encryption key does not match this database\n" +
		"  database: %s\n" +
		"  cause: KEYNEST_ENCRYPTION_KEY differs from the key this database was created with; starting would make stored configuration unreadable\n" +
		"  fix: provide the original key, or delete the database file if the data is disposable",
	ErrAuthSecretMismatch: "Keynest failed to start: auth secret does not match this database\n" +
		"  source: %s\n" +
		"  cause: the session signing key was changed\n" +
		"  fix: use the original key, or pass --rotate-auth-secret to accept the new one (all sessions will be invalidated)",
	ErrCloudflareEnabledValue: "%s must be true or false",
	ErrDBOpen: "Keynest failed to start: cannot open database\n" +
		"  %v",
	ErrServerInit: "Keynest failed to start: cannot initialize server\n" +
		"  %v",
	ErrListen: "Keynest failed to start: cannot listen on %s\n" +
		"  %v",
	WarnWeakPassword:        "admin password is shorter than 12 bytes",
	WarnAuthSecretRotated:   "session signing key rotated; all existing sessions are invalidated",
	InfoKeyCheckInitialized: "wrote key verification records for the database",
	BannerTitle:             "Keynest generated the following secrets for this run:",
	BannerFooter: "These values are not persisted. Restarting generates new ones, which invalidates sessions " +
		"and makes stored configuration unreadable. Set them as environment variables or pass -p/-s/-k to keep them.",
	HelpTitle:           "Keynest v%s — self-hosted configuration center",
	HelpUsage:           "Usage:\n  keynest [flags]",
	HelpGroupService:    "Service:",
	HelpGroupSecurity:   "Security (generated and printed when omitted):",
	HelpGroupNetwork:    "Network:",
	HelpGroupCloudflare: "Cloudflare CDN purge (optional):",
	HelpGroupOther:      "Other:",
	HelpMetaEnv:         "env: %s",
	HelpMetaNoEnv:       "no env",
	HelpMetaDefault:     "default: %s",
	HelpMetaRequired:    "required",
	HelpMetaGenerated:   "generated when omitted",
	HelpPriority: "Precedence: command line flags > environment variables > defaults.\n" +
		"An existing database requires -p/-s/-k explicitly and is verified before startup.",
	HelpExamples: "Examples:\n" +
		"  keynest -d ./data/keynest.db\n" +
		"  keynest -d ./data/keynest.db -p 'secret' -s '...' -k '...'\n" +
		"  KEYNEST_DB=./data/keynest.db keynest\n" +
		"  keynest -h",
	HelpAddr:              "listen address",
	HelpDB:                "SQLite database path",
	HelpAdminPassword:     "administrator login password",
	HelpAuthSecret:        "session signing secret, at least 32 bytes",
	HelpEncryptionKey:     "configuration encryption key, at least 32 bytes; losing it makes stored configuration unreadable",
	HelpTrustedProxies:    "trusted reverse proxy IPs/CIDRs, comma separated",
	HelpPublicURL:         "canonical HTTPS URL of this Keynest instance",
	HelpCloudflareEnabled: "purge CDN cache after publish",
	HelpCloudflareToken:   "zone scoped Cloudflare API token",
	HelpCloudflareZone:    "target Cloudflare zone ID",
	HelpRotateAuthSecret:  "accept a new auth secret for an existing database (invalidates all sessions)",
}

var zhMessages = map[Message]string{
	ErrFlagParse: "Keynest 启动失败：命令行参数无效\n" +
		"  %s\n" +
		"  帮助：keynest -h",
	ErrDBRequired: "Keynest 启动失败：必须指定数据库路径\n" +
		"  请通过 -d/--db 或环境变量 KEYNEST_DB 提供\n" +
		"  帮助：keynest -h",
	ErrSecretsMissingExisting: "Keynest 启动失败：已有数据库必须显式提供密钥\n" +
		"  数据库：%s\n" +
		"  缺少：%s\n" +
		"  已有数据库不会自动生成密钥，请提供创建该库时使用的值\n" +
		"  帮助：keynest -h",
	ErrSecretTooShort: "Keynest 启动失败：%s 长度不足\n" +
		"  来源：%s\n" +
		"  要求：至少 %d 字节，当前 %d 字节\n" +
		"  帮助：keynest -h",
	ErrSecretGenerate: "Keynest 启动失败：无法生成密钥\n" +
		"  %v",
	ErrEncryptionKeyMismatch: "Keynest 启动失败：加密密钥与数据库不匹配\n" +
		"  数据库：%s\n" +
		"  原因：KEYNEST_ENCRYPTION_KEY 与创建该库时使用的密钥不同，继续启动将无法读取历史配置\n" +
		"  处理：提供原密钥；或确认数据可丢弃后删除该数据库文件重新初始化",
	ErrAuthSecretMismatch: "Keynest 启动失败：会话签名密钥与数据库记录不一致\n" +
		"  来源：%s\n" +
		"  原因：签名密钥已被更换\n" +
		"  处理：使用原密钥；若确需轮换，加 --rotate-auth-secret 重新启动（所有会话将失效）",
	ErrCloudflareEnabledValue: "%s 必须为 true 或 false",
	ErrDBOpen: "Keynest 启动失败：无法打开数据库\n" +
		"  %v",
	ErrServerInit: "Keynest 启动失败：无法初始化服务\n" +
		"  %v",
	ErrListen: "Keynest 启动失败：无法监听 %s\n" +
		"  %v",
	WarnWeakPassword:        "管理员密码短于 12 字节",
	WarnAuthSecretRotated:   "会话签名密钥已轮换，所有已登录会话失效",
	InfoKeyCheckInitialized: "已写入密钥校验记录",
	BannerTitle:             "Keynest 未检测到以下密钥，已为本次运行生成：",
	BannerFooter: "这些值不会持久化：重启后会重新生成，导致会话失效、已保存配置无法解密。" +
		"请写入环境变量，或用 -p/-s/-k 传入以固定下来。",
	HelpTitle:           "Keynest 枢钥 v%s — 自建配置管理中心",
	HelpUsage:           "用法：\n  keynest [参数]",
	HelpGroupService:    "服务：",
	HelpGroupSecurity:   "安全（未提供时自动生成并打印）：",
	HelpGroupNetwork:    "网络：",
	HelpGroupCloudflare: "Cloudflare CDN 刷新（可选）：",
	HelpGroupOther:      "其他：",
	HelpMetaEnv:         "环境变量：%s",
	HelpMetaNoEnv:       "无环境变量",
	HelpMetaDefault:     "默认：%s",
	HelpMetaRequired:    "必填",
	HelpMetaGenerated:   "缺省时自动生成",
	HelpPriority: "优先级：命令行参数 > 环境变量 > 默认值。\n" +
		"已有数据库必须显式提供 -p/-s/-k，并在启动前完成校验。",
	HelpExamples: "示例：\n" +
		"  keynest -d ./data/keynest.db\n" +
		"  keynest -d ./data/keynest.db -p '密码' -s '...' -k '...'\n" +
		"  KEYNEST_DB=./data/keynest.db keynest\n" +
		"  keynest -h",
	HelpAddr:              "监听地址",
	HelpDB:                "SQLite 数据库路径",
	HelpAdminPassword:     "管理员登录密码",
	HelpAuthSecret:        "会话签名密钥，至少 32 字节",
	HelpEncryptionKey:     "配置加密密钥，至少 32 字节；丢失后已保存配置无法解密",
	HelpTrustedProxies:    "信任的反向代理 IP/CIDR，逗号分隔",
	HelpPublicURL:         "本实例的规范 HTTPS 地址",
	HelpCloudflareEnabled: "发布后刷新 CDN 缓存",
	HelpCloudflareToken:   "Zone 级 Cloudflare API Token",
	HelpCloudflareZone:    "目标 Cloudflare Zone ID",
	HelpRotateAuthSecret:  "为已有数据库接受新的签名密钥（所有会话将失效）",
}
